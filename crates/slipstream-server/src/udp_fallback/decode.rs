use super::{dummy_sockaddr_storage, FallbackManager, PacketContext};
use crate::server::{DedupCache, ServerError, Slot};
use slipstream_dns::{decode_query_with_domains, raw_labels_wire_len, DecodeQueryError, Question};
use slipstream_ffi::picoquic::{
    picoquic_cnx_t, picoquic_get_first_cnx, picoquic_get_next_cnx, picoquic_incoming_packet_ex,
    picoquic_quic_t, slipstream_disable_ack_delay,
};
use slipstream_ffi::take_stateless_packet_for_cid;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub(crate) fn hash_question(q: &Question) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    if !q.raw_labels.is_empty() {
        for lbl in &q.raw_labels {
            for &b in lbl {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^= 0xff;
            h = h.wrapping_mul(0x100000001b3);
        }
    } else {
        for &b in q.name.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
}

/// 128-bit case-insensitive (payload-based) deduplication key for a decoded QUIC query.
/// Invariant to DNS 0x20 case randomization and upstream resolver source IP/port changes.
pub(crate) fn hash_query_payload_128(payload: &[u8], batch_ok: bool, tcp_batch_ok: bool) -> u128 {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x9e3779b97f4a7c15;
    let flags = (batch_ok as u64) | ((tcp_batch_ok as u64) << 1);
    h1 ^= flags;
    h1 = h1.wrapping_mul(0x100000001b3);
    h2 ^= (payload.len() as u64) ^ (flags << 32);
    h2 = h2.wrapping_mul(0x517cc1b727220a95);
    for (idx, &b) in payload.iter().enumerate() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (b as u64).wrapping_add((idx as u64).wrapping_mul(0x9e37));
        h2 = h2.wrapping_mul(0x517cc1b727220a95);
    }
    (h1 as u128) | ((h2 as u128) << 64)
}

pub(crate) fn udp_slot_max_txt_payload(
    peer: SocketAddr,
    tcp_batch_ok: bool,
    client_edns_size: u16,
    question: &Question,
) -> usize {
    let is_v6_udp = match peer {
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
        SocketAddr::V4(_) => false,
    };
    let resp_budget = if is_v6_udp || !tcp_batch_ok {
        1224usize
    } else if client_edns_size >= 3950 {
        3920usize
    } else if client_edns_size >= 1450 {
        1440usize
    } else {
        1224usize
    };
    let qname_wire_len = raw_labels_wire_len(&question.raw_labels, &question.name);
    let dns_overhead = 12 + qname_wire_len + 4 + 12 + 11 + (resp_budget / 255 + 2);
    resp_budget.saturating_sub(dns_overhead).max(256)
}

fn is_live_cnx(quic: *mut picoquic_quic_t, cnx_id: usize) -> bool {
    let mut cnx = unsafe { picoquic_get_first_cnx(quic) };
    while !cnx.is_null() {
        if cnx as usize == cnx_id {
            return true;
        }
        cnx = unsafe { picoquic_get_next_cnx(cnx) };
    }
    false
}

/// Handle a DNS query received over persistent TCP/53 (after TC=1 or direct TCP).
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_tcp_packet(
    slots: &mut Vec<Slot>,
    packet: &[u8],
    peer: SocketAddr,
    reply_permit: mpsc::OwnedPermit<Vec<u8>>,
    context: &PacketContext<'_>,
    recent_tc_queries: &mut HashMap<u64, (usize, libc::c_int, Instant)>,
    dedup_cache: &DedupCache,
    now: Instant,
    dedup_hits: &mut u64,
) -> Result<(), ServerError> {
    match decode_query_with_domains(packet, context.domains) {
        Ok(query) => {
            let qhash = hash_question(&query.question);
            let qhash128 =
                hash_query_payload_128(&query.payload, query.batch_ok, query.tcp_batch_ok);
            let qplen = query.payload.len();
            if let Some(cached) = dedup_cache.get((qhash128, true), now) {
                *dedup_hits += 1;
                slots.push(Slot {
                    peer,
                    id: query.id,
                    rd: query.rd,
                    cd: query.cd,
                    question: query.question,
                    rcode: cached.rcode,
                    cnx: std::ptr::null_mut(),
                    path_id: -1,
                    payload_override: cached.payload.clone(),
                    batch_ok: query.batch_ok,
                    tcp_batch_ok: query.tcp_batch_ok,
                    client_edns_size: query.client_edns_size.max(4096),
                    query_payload_len: qplen,
                    qname_hash: qhash,
                    qname_hash128: qhash128,
                    tc_only: cached.tc,
                    from_dedup_cache: true,
                    tcp_reply: Some(reply_permit),
                });
                return Ok(());
            }
            // Deduplicate: if this exact QNAME was already ingested on UDP before returning TC=1,
            // reuse its (cnx, path_id) directly without feeding duplicate bytes to picoquic.
            if let Some((cnx_id, path_id, ts)) = recent_tc_queries.remove(&qhash) {
                if ts.elapsed() < Duration::from_secs(3) && is_live_cnx(context.quic, cnx_id) {
                    slots.push(Slot {
                        peer,
                        id: query.id,
                        rd: query.rd,
                        cd: query.cd,
                        question: query.question,
                        rcode: None,
                        cnx: cnx_id as *mut picoquic_cnx_t,
                        path_id,
                        payload_override: None,
                        batch_ok: true,
                        tcp_batch_ok: true,
                        client_edns_size: query.client_edns_size.max(4096),
                        query_payload_len: qplen,
                        qname_hash: qhash,
                        qname_hash128: qhash128,
                        tc_only: false,
                        from_dedup_cache: false,
                        tcp_reply: Some(reply_permit),
                    });
                    return Ok(());
                }
            }

            let mut peer_storage = dummy_sockaddr_storage();
            let mut local_storage = unsafe { std::ptr::read(context.local_addr_storage) };
            let mut first_cnx: *mut picoquic_cnx_t = std::ptr::null_mut();
            let mut first_path: libc::c_int = -1;
            let ret = unsafe {
                picoquic_incoming_packet_ex(
                    context.quic,
                    query.payload.as_ptr() as *mut u8,
                    query.payload.len(),
                    &mut peer_storage as *mut _ as *mut libc::sockaddr,
                    &mut local_storage as *mut _ as *mut libc::sockaddr,
                    0,
                    0,
                    &mut first_cnx,
                    &mut first_path,
                    context.current_time,
                )
            };
            if ret < 0 {
                return Ok(());
            }
            if first_cnx.is_null() {
                if let Some(payload) =
                    unsafe { take_stateless_packet_for_cid(context.quic, &query.payload) }
                {
                    if !payload.is_empty() {
                        slots.push(Slot {
                            peer,
                            id: query.id,
                            rd: query.rd,
                            cd: query.cd,
                            question: query.question,
                            rcode: None,
                            cnx: std::ptr::null_mut(),
                            path_id: -1,
                            payload_override: Some(payload),
                            batch_ok: false,
                            tcp_batch_ok: false,
                            client_edns_size: query.client_edns_size.max(4096),
                            query_payload_len: qplen,
                            qname_hash: qhash,
                            qname_hash128: qhash128,
                            tc_only: false,
                            from_dedup_cache: false,
                            tcp_reply: Some(reply_permit),
                        });
                    }
                }
                return Ok(());
            }
            unsafe {
                slipstream_disable_ack_delay(first_cnx);
            }
            slots.push(Slot {
                peer,
                id: query.id,
                rd: query.rd,
                cd: query.cd,
                question: query.question,
                rcode: None,
                cnx: first_cnx,
                path_id: first_path,
                payload_override: None,
                batch_ok: query.batch_ok,
                tcp_batch_ok: query.tcp_batch_ok,
                client_edns_size: query.client_edns_size.max(4096),
                query_payload_len: qplen,
                qname_hash: qhash,
                qname_hash128: qhash128,
                tc_only: false,
                from_dedup_cache: false,
                tcp_reply: Some(reply_permit),
            });
            Ok(())
        }
        Err(DecodeQueryError::TcpProbe {
            id,
            rd,
            cd,
            question,
            size,
        }) => {
            let mut payload = Vec::with_capacity(size);
            payload.extend_from_slice(b"SLIPTCP:");
            payload.resize(size, b'T');
            slots.push(Slot {
                peer,
                id,
                rd,
                cd,
                question,
                rcode: None,
                cnx: std::ptr::null_mut(),
                path_id: -1,
                payload_override: Some(payload),
                batch_ok: false,
                tcp_batch_ok: false,
                client_edns_size: 4096,
                query_payload_len: 0,
                qname_hash: 0,
                qname_hash128: 0,
                tc_only: false,
                from_dedup_cache: false,
                tcp_reply: Some(reply_permit),
            });
            Ok(())
        }
        Err(DecodeQueryError::ProbeReply {
            id,
            rd,
            cd,
            question,
            payload,
            edns_udp_size,
        }) => {
            slots.push(Slot {
                peer,
                id,
                rd,
                cd,
                question,
                rcode: None,
                cnx: std::ptr::null_mut(),
                path_id: -1,
                payload_override: Some(payload),
                batch_ok: false,
                tcp_batch_ok: false,
                client_edns_size: edns_udp_size,
                query_payload_len: 0,
                qname_hash: 0,
                qname_hash128: 0,
                tc_only: false,
                from_dedup_cache: false,
                tcp_reply: Some(reply_permit),
            });
            Ok(())
        }
        Err(DecodeQueryError::Reply {
            id,
            rd,
            cd,
            question,
            rcode,
        }) => {
            if let Some(question) = question {
                slots.push(Slot {
                    peer,
                    id,
                    rd,
                    cd,
                    question,
                    rcode: Some(rcode),
                    cnx: std::ptr::null_mut(),
                    path_id: -1,
                    payload_override: None,
                    batch_ok: false,
                    tcp_batch_ok: false,
                    client_edns_size: 4096,
                    query_payload_len: 0,
                    qname_hash: 0,
                    qname_hash128: 0,
                    tc_only: false,
                    from_dedup_cache: false,
                    tcp_reply: Some(reply_permit),
                });
            }
            Ok(())
        }
        Err(DecodeQueryError::Drop) => Ok(()),
    }
}

enum DecodeSlotOutcome {
    Slot(Slot),
    DnsOnly,
    Drop,
}

#[allow(dead_code)]
pub(crate) async fn handle_packet(
    slots: &mut Vec<Slot>,
    packet: &[u8],
    peer: SocketAddr,
    context: &PacketContext<'_>,
    fallback_mgr: &mut Option<FallbackManager>,
) -> Result<(), ServerError> {
    let mut hits = 0u64;
    handle_packet_dedup(
        slots,
        packet,
        peer,
        context,
        fallback_mgr,
        None,
        Instant::now(),
        &mut hits,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_packet_dedup(
    slots: &mut Vec<Slot>,
    packet: &[u8],
    peer: SocketAddr,
    context: &PacketContext<'_>,
    fallback_mgr: &mut Option<FallbackManager>,
    dedup_cache: Option<&DedupCache>,
    now: Instant,
    dedup_hits: &mut u64,
) -> Result<(), ServerError> {
    if let Some(manager) = fallback_mgr.as_mut() {
        if manager.is_active_fallback_peer(peer) {
            manager.forward_existing(packet, peer).await;
            return Ok(());
        }
    }

    match decode_slot(
        packet,
        peer,
        context.domains,
        context.quic,
        context.current_time,
        context.local_addr_storage,
        dedup_cache,
        now,
        dedup_hits,
    )? {
        DecodeSlotOutcome::Slot(slot) => {
            if let Some(manager) = fallback_mgr.as_mut() {
                manager.mark_dns(peer);
            }
            slots.push(slot);
        }
        DecodeSlotOutcome::DnsOnly => {
            if let Some(manager) = fallback_mgr.as_mut() {
                manager.mark_dns(peer);
            }
        }
        DecodeSlotOutcome::Drop => {
            if let Some(manager) = fallback_mgr.as_mut() {
                manager.handle_non_dns(packet, peer).await;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decode_slot(
    packet: &[u8],
    peer: SocketAddr,
    domains: &[&str],
    quic: *mut picoquic_quic_t,
    current_time: u64,
    local_addr_storage: &slipstream_ffi::SockaddrStorage,
    dedup_cache: Option<&DedupCache>,
    now: Instant,
    dedup_hits: &mut u64,
) -> Result<DecodeSlotOutcome, ServerError> {
    match decode_query_with_domains(packet, domains) {
        Ok(query) => {
            let qhash = hash_question(&query.question);
            let qhash128 =
                hash_query_payload_128(&query.payload, query.batch_ok, query.tcp_batch_ok);
            let qplen = query.payload.len();
            if let Some(cache) = dedup_cache {
                if let Some(cached) = cache.get((qhash128, false), now) {
                    let fits_udp = match &cached.payload {
                        Some(p) => {
                            let max_txt = udp_slot_max_txt_payload(
                                peer,
                                query.tcp_batch_ok,
                                query.client_edns_size,
                                &query.question,
                            );
                            p.len() <= max_txt
                        }
                        None => true,
                    };
                    if fits_udp {
                        *dedup_hits += 1;
                        return Ok(DecodeSlotOutcome::Slot(Slot {
                            peer,
                            id: query.id,
                            rd: query.rd,
                            cd: query.cd,
                            question: query.question,
                            rcode: cached.rcode,
                            cnx: std::ptr::null_mut(),
                            path_id: -1,
                            payload_override: cached.payload.clone(),
                            batch_ok: query.batch_ok,
                            tcp_batch_ok: query.tcp_batch_ok,
                            client_edns_size: query.client_edns_size,
                            query_payload_len: qplen,
                            qname_hash: qhash,
                            qname_hash128: qhash128,
                            tc_only: cached.tc,
                            from_dedup_cache: true,
                            tcp_reply: None,
                        }));
                    }
                }
            }
            let mut peer_storage = dummy_sockaddr_storage();
            let mut local_storage = unsafe { std::ptr::read(local_addr_storage) };
            let mut first_cnx: *mut picoquic_cnx_t = std::ptr::null_mut();
            let mut first_path: libc::c_int = -1;
            let ret = unsafe {
                picoquic_incoming_packet_ex(
                    quic,
                    query.payload.as_ptr() as *mut u8,
                    query.payload.len(),
                    &mut peer_storage as *mut _ as *mut libc::sockaddr,
                    &mut local_storage as *mut _ as *mut libc::sockaddr,
                    0,
                    0,
                    &mut first_cnx,
                    &mut first_path,
                    current_time,
                )
            };
            if ret < 0 {
                return Err(ServerError::new("Failed to process QUIC packet"));
            }
            if first_cnx.is_null() {
                if let Some(payload) =
                    unsafe { take_stateless_packet_for_cid(quic, &query.payload) }
                {
                    if !payload.is_empty() {
                        return Ok(DecodeSlotOutcome::Slot(Slot {
                            peer,
                            id: query.id,
                            rd: query.rd,
                            cd: query.cd,
                            question: query.question,
                            rcode: None,
                            cnx: std::ptr::null_mut(),
                            path_id: -1,
                            payload_override: Some(payload),
                            batch_ok: false,
                            tcp_batch_ok: false,
                            client_edns_size: query.client_edns_size,
                            query_payload_len: qplen,
                            qname_hash: qhash,
                            qname_hash128: qhash128,
                            tc_only: false,
                            from_dedup_cache: false,
                            tcp_reply: None,
                        }));
                    }
                }
                return Ok(DecodeSlotOutcome::DnsOnly);
            }
            unsafe {
                slipstream_disable_ack_delay(first_cnx);
            }
            Ok(DecodeSlotOutcome::Slot(Slot {
                peer,
                id: query.id,
                rd: query.rd,
                cd: query.cd,
                question: query.question,
                rcode: None,
                cnx: first_cnx,
                path_id: first_path,
                payload_override: None,
                batch_ok: query.batch_ok,
                tcp_batch_ok: query.tcp_batch_ok,
                client_edns_size: query.client_edns_size,
                query_payload_len: qplen,
                qname_hash: qhash,
                qname_hash128: qhash128,
                tc_only: false,
                from_dedup_cache: false,
                tcp_reply: None,
            }))
        }
        Err(DecodeQueryError::Drop) => Ok(DecodeSlotOutcome::Drop),
        Err(DecodeQueryError::TcpProbe {
            id,
            rd,
            cd,
            question,
            size: _,
        }) => Ok(DecodeSlotOutcome::Slot(Slot {
            peer,
            id,
            rd,
            cd,
            question,
            rcode: None,
            cnx: std::ptr::null_mut(),
            path_id: -1,
            payload_override: None,
            batch_ok: false,
            tcp_batch_ok: false,
            client_edns_size: 4096,
            query_payload_len: 0,
            qname_hash: 0,
            qname_hash128: 0,
            tc_only: true,
            from_dedup_cache: false,
            tcp_reply: None,
        })),
        Err(DecodeQueryError::ProbeReply {
            id,
            rd,
            cd,
            question,
            payload,
            edns_udp_size,
        }) => Ok(DecodeSlotOutcome::Slot(Slot {
            peer,
            id,
            rd,
            cd,
            question,
            rcode: None,
            cnx: std::ptr::null_mut(),
            path_id: -1,
            payload_override: Some(payload),
            batch_ok: false,
            tcp_batch_ok: false,
            client_edns_size: edns_udp_size,
            query_payload_len: 0,
            qname_hash: 0,
            qname_hash128: 0,
            tc_only: false,
            from_dedup_cache: false,
            tcp_reply: None,
        })),
        Err(DecodeQueryError::Reply {
            id,
            rd,
            cd,
            question,
            rcode,
        }) => {
            let Some(question) = question else {
                // Treat empty-question queries (QDCOUNT=0) as non-DNS for fallback.
                return Ok(DecodeSlotOutcome::Drop);
            };
            Ok(DecodeSlotOutcome::Slot(Slot {
                peer,
                id,
                rd,
                cd,
                question,
                rcode: Some(rcode),
                cnx: std::ptr::null_mut(),
                path_id: -1,
                payload_override: None,
                batch_ok: false,
                tcp_batch_ok: false,
                client_edns_size: 1232,
                query_payload_len: 0,
                qname_hash: 0,
                qname_hash128: 0,
                tc_only: false,
                from_dedup_cache: false,
                tcp_reply: None,
            }))
        }
    }
}
