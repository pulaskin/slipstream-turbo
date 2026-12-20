use crate::error::ClientError;
use slipstream_core::net::is_transient_udp_error;
use slipstream_dns::{
    build_qname, build_qname_base32_batch, build_qname_base64ci, build_qname_base64ci_batch,
    build_qname_base64ci_tcp_batch, build_qname_cobs255_labels, build_qname_cobs255_tcp_labels,
    encode_query, encode_query_raw, encode_query_with_edns, QueryParams, CLASS_IN,
    EDNS_UDP_PAYLOAD_LARGE, RR_TXT,
};
use slipstream_ffi::picoquic::{
    picoquic_cnx_t, picoquic_current_time, picoquic_prepare_packet_ex, slipstream_clear_poll,
    slipstream_request_poll,
};
use slipstream_ffi::ClientConfig;
use std::collections::HashMap;
use tokio::net::UdpSocket as TokioUdpSocket;

use super::path::refresh_resolver_path;
use super::resolver::{sockaddr_storage_to_socket_addr, PeerAddrMode, ResolverState};

const AUTHORITATIVE_POLL_TIMEOUT_US: u64 = 2_000_000;

pub(crate) fn expire_inflight_polls(inflight_poll_ids: &mut HashMap<u16, u64>, now: u64) {
    if inflight_poll_ids.is_empty() {
        return;
    }
    let expire_before = now.saturating_sub(AUTHORITATIVE_POLL_TIMEOUT_US);
    let mut expired = Vec::new();
    for (id, sent_at) in inflight_poll_ids.iter() {
        if *sent_at <= expire_before {
            expired.push(*id);
        }
    }
    for id in expired {
        inflight_poll_ids.remove(&id);
    }
}

pub(crate) fn encode_slipstream_query(
    payload: &[u8],
    domain: &str,
    dns_id: u16,
    use_cobs255: bool,
    use_base64ci: bool,
    use_batch: bool,
    use_tcp_batch: bool,
) -> Result<Vec<u8>, ClientError> {
    if use_cobs255 && use_batch {
        let labels = if use_tcp_batch {
            build_qname_cobs255_tcp_labels(payload, domain)
        } else {
            build_qname_cobs255_labels(payload, domain)
        }
        .map_err(|err| ClientError::new(err.to_string()))?;
        return encode_query_raw(
            dns_id,
            &labels,
            RR_TXT,
            CLASS_IN,
            true,
            false,
            EDNS_UDP_PAYLOAD_LARGE,
        )
        .map_err(|err| ClientError::new(err.to_string()));
    }
    let qname = if use_base64ci && use_batch && use_tcp_batch {
        build_qname_base64ci_tcp_batch(payload, domain)
    } else if use_base64ci && use_batch {
        build_qname_base64ci_batch(payload, domain)
    } else if use_batch {
        build_qname_base32_batch(payload, domain)
    } else if use_base64ci {
        build_qname_base64ci(payload, domain)
    } else {
        build_qname(payload, domain)
    }
    .map_err(|err| ClientError::new(err.to_string()))?;
    let params = QueryParams {
        id: dns_id,
        qname: &qname,
        qtype: RR_TXT,
        qclass: CLASS_IN,
        rd: true,
        cd: false,
        qdcount: 1,
        is_query: true,
    };
    if use_batch {
        encode_query_with_edns(&params, EDNS_UDP_PAYLOAD_LARGE)
    } else {
        encode_query(&params)
    }
    .map_err(|err| ClientError::new(err.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_poll_queries(
    cnx: *mut picoquic_cnx_t,
    udp: &TokioUdpSocket,
    config: &ClientConfig<'_>,
    use_cobs255: bool,
    use_base64ci: bool,
    use_batch: bool,
    use_tcp_batch: bool,
    local_addr_storage: &mut slipstream_ffi::SockaddrStorage,
    dns_id: &mut u16,
    resolver: &mut ResolverState,
    peer_addr_mode: PeerAddrMode,
    remaining: &mut usize,
    send_buf: &mut [u8],
) -> Result<(), ClientError> {
    if !refresh_resolver_path(cnx, resolver) {
        return Ok(());
    }
    let mut remaining_count = *remaining;
    *remaining = 0;

    while remaining_count > 0 {
        let current_time = unsafe { picoquic_current_time() };
        unsafe {
            slipstream_request_poll(cnx);
        }

        let mut send_length: libc::size_t = 0;
        let mut addr_to: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
        let mut addr_from: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
        let mut if_index: libc::c_int = 0;
        let ret = unsafe {
            picoquic_prepare_packet_ex(
                cnx,
                resolver.path_id,
                current_time,
                send_buf.as_mut_ptr(),
                send_buf.len(),
                &mut send_length,
                &mut addr_to,
                &mut addr_from,
                &mut if_index,
                std::ptr::null_mut(),
            )
        };
        if ret < 0 {
            return Err(ClientError::new("Failed preparing poll packet"));
        }
        if send_length == 0 || addr_to.ss_family == 0 {
            unsafe {
                slipstream_clear_poll(cnx);
            }
            *remaining = remaining_count;
            break;
        }

        remaining_count -= 1;
        *local_addr_storage = addr_from;
        resolver.local_addr_storage = Some(unsafe { std::ptr::read(local_addr_storage) });
        resolver.debug.send_packets = resolver.debug.send_packets.saturating_add(1);
        resolver.debug.send_bytes = resolver.debug.send_bytes.saturating_add(send_length as u64);
        resolver.debug.polls_sent = resolver.debug.polls_sent.saturating_add(1);

        let poll_id = *dns_id;
        *dns_id = dns_id.wrapping_add(1);
        let packet = encode_slipstream_query(
            &send_buf[..send_length],
            config.domain,
            poll_id,
            use_cobs255,
            use_base64ci,
            use_batch,
            use_tcp_batch,
        )?;

        let dest = sockaddr_storage_to_socket_addr(&addr_to)?;
        let dest = peer_addr_mode.canonicalize(dest);
        if let Err(err) = udp.send_to(&packet, dest).await {
            if is_transient_udp_error(&err) {
                remaining_count = remaining_count.saturating_add(1);
                *remaining = remaining_count;
                break;
            }
            return Err(ClientError::new(err.to_string()));
        }
        if dest == resolver.addr {
            resolver.inflight_poll_ids.insert(poll_id, current_time);
        }
    }

    Ok(())
}
