use crate::base32;
use crate::base64ci::{self, BASE64_CI_ALPHABET, BASE64_CI_PREFIX};
use crate::cobs255::{
    self, BASE32_BATCH_PREFIX, BASE64_CI_BATCH_PREFIX, BASE64_CI_TCP_BATCH_PREFIX,
    COBS255_BATCH_PREFIX, COBS255_TCP_BATCH_PREFIX,
};
use crate::name::{encode_name, encode_raw_labels, extract_subdomain_labels_multi, parse_name_raw};
use crate::types::{
    DecodeQueryError, DecodedQuery, DnsError, QueryParams, Rcode, ResponseParams,
    BATCH_RESPONSE_MAGIC, EDNS_UDP_PAYLOAD, EDNS_UDP_PAYLOAD_LARGE, RR_OPT, RR_TXT,
};
use crate::wire::{
    parse_edns_udp_size, parse_header, parse_question, parse_question_for_reply, read_u16,
    read_u32, write_u16, write_u32,
};

pub fn decode_query(packet: &[u8], domain: &str) -> Result<DecodedQuery, DecodeQueryError> {
    decode_query_with_domains(packet, &[domain])
}

pub fn decode_query_with_domains(
    packet: &[u8],
    domains: &[&str],
) -> Result<DecodedQuery, DecodeQueryError> {
    let header = match parse_header(packet) {
        Some(header) => header,
        None => return Err(DecodeQueryError::Drop),
    };

    let rd = header.rd;
    let cd = header.cd;

    if header.is_response {
        let question = parse_question_for_reply(packet, header.qdcount, header.offset)?;
        return Err(DecodeQueryError::Reply {
            id: header.id,
            rd,
            cd,
            question,
            rcode: Rcode::FormatError,
        });
    }

    if header.qdcount != 1 {
        let question = parse_question_for_reply(packet, header.qdcount, header.offset)?;
        return Err(DecodeQueryError::Reply {
            id: header.id,
            rd,
            cd,
            question,
            rcode: Rcode::FormatError,
        });
    }

    let (question, q_end_offset) = match parse_question(packet, header.offset) {
        Ok(res) => res,
        Err(_) => return Err(DecodeQueryError::Drop),
    };

    let client_edns_size = parse_edns_udp_size(
        packet,
        q_end_offset,
        header.ancount,
        header.nscount,
        header.arcount,
    );

    if question.qtype != RR_TXT {
        return Err(DecodeQueryError::Reply {
            id: header.id,
            rd,
            cd,
            question: Some(question),
            rcode: Rcode::NameError,
        });
    }

    let sub_labels = match extract_subdomain_labels_multi(&question.raw_labels, domains) {
        Ok(labels) => labels,
        Err(rcode) => {
            return Err(DecodeQueryError::Reply {
                id: header.id,
                rd,
                cd,
                question: Some(question),
                rcode,
            })
        }
    };

    // Fast probe handlers operating directly on raw labels (supports 0x00..=0xFF).
    if let Some(first_lbl) = sub_labels.first() {
        if first_lbl.eq_ignore_ascii_case(b"9r8") {
            let end_idx = if sub_labels.len() >= 3 {
                sub_labels.len() - 1
            } else {
                sub_labels.len()
            };
            let mut payload = Vec::with_capacity(256);
            payload.extend_from_slice(b"SLIP8OK:");
            for lbl in &sub_labels[1..end_idx] {
                payload.extend_from_slice(lbl);
            }
            return Err(DecodeQueryError::ProbeReply {
                id: header.id,
                rd,
                cd,
                question,
                payload,
                edns_udp_size: EDNS_UDP_PAYLOAD_LARGE,
            });
        }
        if first_lbl.len() >= 5 && first_lbl[..4].eq_ignore_ascii_case(b"9big") {
            let sz = std::str::from_utf8(&first_lbl[4..])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1200)
                .clamp(16, 3950);
            let mut payload = Vec::with_capacity(sz);
            payload.extend_from_slice(b"SLIPBIG:");
            payload.resize(sz, b'B');
            return Err(DecodeQueryError::ProbeReply {
                id: header.id,
                rd,
                cd,
                question,
                payload,
                edns_udp_size: EDNS_UDP_PAYLOAD_LARGE,
            });
        }
        if first_lbl.len() >= 5 && first_lbl[..4].eq_ignore_ascii_case(b"9tcp") {
            let sz = std::str::from_utf8(&first_lbl[4..])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(32000)
                .clamp(16, 60000);
            return Err(DecodeQueryError::TcpProbe {
                id: header.id,
                rd,
                cd,
                question,
                size: sz,
            });
        }
    }

    let total_sub_bytes: usize = sub_labels.iter().map(|l| l.len()).sum();
    if total_sub_bytes == 0 {
        return Err(DecodeQueryError::Reply {
            id: header.id,
            rd,
            cd,
            question: Some(question),
            rcode: Rcode::NameError,
        });
    }
    let mut ub = Vec::with_capacity(total_sub_bytes);
    for lbl in &sub_labels {
        ub.extend_from_slice(lbl);
    }

    if ub.len() >= 6 && ub[..6].eq_ignore_ascii_case(b"9probe") {
        let mut payload = Vec::with_capacity(900);
        payload.extend_from_slice(b"SLIPOK9:");
        payload.resize(900, b'P');
        return Err(DecodeQueryError::ProbeReply {
            id: header.id,
            rd,
            cd,
            question,
            payload,
            edns_udp_size: EDNS_UDP_PAYLOAD,
        });
    }
    if ub.len() >= 4 && ub[..4].eq_ignore_ascii_case(b"9c64") {
        let matched = ub.len() >= 68
            && ub[4..68]
                .iter()
                .zip(BASE64_CI_ALPHABET.iter())
                .all(|(&got, &want)| got.to_ascii_lowercase() == want);
        let payload = if matched {
            b"SLIP64OK".to_vec()
        } else {
            b"SLIP64NO".to_vec()
        };
        return Err(DecodeQueryError::ProbeReply {
            id: header.id,
            rd,
            cd,
            question,
            payload,
            edns_udp_size: EDNS_UDP_PAYLOAD,
        });
    }

    let (payload, batch_ok, tcp_batch_ok) = match ub[0] {
        COBS255_TCP_BATCH_PREFIX => match cobs255::decode(&ub[1..]) {
            Ok(p) => (p, true, true),
            Err(_) => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        BASE64_CI_TCP_BATCH_PREFIX => match std::str::from_utf8(&ub[1..])
            .ok()
            .and_then(|s| base64ci::decode(s).ok())
        {
            Some(p) => (p, true, true),
            None => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        COBS255_BATCH_PREFIX => match cobs255::decode(&ub[1..]) {
            Ok(p) => (p, true, false),
            Err(_) => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        BASE64_CI_BATCH_PREFIX => match std::str::from_utf8(&ub[1..])
            .ok()
            .and_then(|s| base64ci::decode(s).ok())
        {
            Some(p) => (p, true, false),
            None => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        BASE32_BATCH_PREFIX => match std::str::from_utf8(&ub[1..])
            .ok()
            .and_then(|s| base32::decode(s).ok())
        {
            Some(p) => (p, true, false),
            None => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        BASE64_CI_PREFIX => match std::str::from_utf8(&ub[1..])
            .ok()
            .and_then(|s| base64ci::decode(s).ok())
        {
            Some(p) => (p, false, false),
            None => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
        _ => match std::str::from_utf8(&ub)
            .ok()
            .and_then(|s| base32::decode(s).ok())
        {
            Some(p) => (p, false, false),
            None => {
                return Err(DecodeQueryError::Reply {
                    id: header.id,
                    rd,
                    cd,
                    question: Some(question),
                    rcode: Rcode::ServerFailure,
                })
            }
        },
    };

    Ok(DecodedQuery {
        id: header.id,
        rd,
        cd,
        question,
        payload,
        batch_ok,
        tcp_batch_ok,
        client_edns_size,
    })
}

pub fn encode_query(params: &QueryParams<'_>) -> Result<Vec<u8>, DnsError> {
    encode_query_with_edns(params, EDNS_UDP_PAYLOAD)
}

pub fn encode_query_with_edns(
    params: &QueryParams<'_>,
    edns_udp_size: u16,
) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(256);
    let mut flags = 0u16;
    if !params.is_query {
        flags |= 0x8000;
    }
    if params.rd {
        flags |= 0x0100;
    }
    if params.cd {
        flags |= 0x0010;
    }

    write_u16(&mut out, params.id);
    write_u16(&mut out, flags);
    write_u16(&mut out, params.qdcount);
    write_u16(&mut out, 0);
    write_u16(&mut out, 0);
    write_u16(&mut out, 1);

    if params.qdcount > 0 {
        encode_name(params.qname, &mut out)?;
        write_u16(&mut out, params.qtype);
        write_u16(&mut out, params.qclass);
    }

    let edns = if edns_udp_size == 0 {
        EDNS_UDP_PAYLOAD
    } else {
        edns_udp_size
    };
    encode_opt_record_with_size(&mut out, edns)?;

    Ok(out)
}

/// Encode a DNS query from raw binary labels (supports arbitrary 8-bit COBS-255 labels)
/// and explicit EDNS UDP payload size (e.g. 4096 for DoT/DoH batching).
pub fn encode_query_raw(
    id: u16,
    raw_labels: &[Vec<u8>],
    qtype: u16,
    qclass: u16,
    rd: bool,
    cd: bool,
    edns_udp_size: u16,
) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(280);
    let mut flags = 0u16;
    if rd {
        flags |= 0x0100;
    }
    if cd {
        flags |= 0x0010;
    }
    write_u16(&mut out, id);
    write_u16(&mut out, flags);
    write_u16(&mut out, 1);
    write_u16(&mut out, 0);
    write_u16(&mut out, 0);
    write_u16(&mut out, 1);

    encode_raw_labels(raw_labels, &mut out)?;
    write_u16(&mut out, qtype);
    write_u16(&mut out, qclass);

    let edns = if edns_udp_size == 0 {
        EDNS_UDP_PAYLOAD
    } else {
        edns_udp_size
    };
    encode_opt_record_with_size(&mut out, edns)?;
    Ok(out)
}

pub fn encode_response(params: &ResponseParams<'_>) -> Result<Vec<u8>, DnsError> {
    let payload_len = if params.tc {
        0
    } else {
        params.payload.map(|payload| payload.len()).unwrap_or(0)
    };

    let mut rcode = if params.tc {
        Rcode::Ok
    } else {
        params.rcode.unwrap_or(if payload_len > 0 {
            Rcode::Ok
        } else {
            Rcode::NameError
        })
    };

    let mut ancount = 0u16;
    if !params.tc && payload_len > 0 && rcode == Rcode::Ok {
        ancount = 1;
    } else if !params.tc && params.rcode.is_some() {
        rcode = params.rcode.unwrap_or(Rcode::Ok);
    }
    let include_soa =
        !params.tc && ancount == 0 && (rcode == Rcode::Ok || rcode == Rcode::NameError);
    let nscount: u16 = if include_soa { 1 } else { 0 };

    let mut out = Vec::with_capacity(payload_len + 256);
    let mut flags = 0x8000 | 0x0400;
    if params.tc {
        flags |= 0x0200;
    }
    if params.rd {
        flags |= 0x0100;
    }
    if params.cd {
        flags |= 0x0010;
    }
    flags |= rcode.to_u8() as u16;

    write_u16(&mut out, params.id);
    write_u16(&mut out, flags);
    write_u16(&mut out, 1);
    write_u16(&mut out, ancount);
    write_u16(&mut out, nscount);
    write_u16(&mut out, 1);

    if !params.question.raw_labels.is_empty() {
        encode_raw_labels(&params.question.raw_labels, &mut out)?;
    } else {
        encode_name(&params.question.name, &mut out)?;
    }
    write_u16(&mut out, params.question.qtype);
    write_u16(&mut out, params.question.qclass);

    if ancount == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        write_u16(&mut out, params.question.qtype);
        write_u16(&mut out, params.question.qclass);
        write_u32(&mut out, 60);
        let chunk_count = payload_len.div_ceil(255);
        let rdata_len = payload_len + chunk_count;
        if rdata_len > u16::MAX as usize {
            return Err(DnsError::new("payload too long"));
        }
        write_u16(&mut out, rdata_len as u16);
        if let Some(payload) = params.payload {
            let mut remaining = payload_len;
            let mut cursor = 0;
            while remaining > 0 {
                let chunk_len = remaining.min(255);
                out.push(chunk_len as u8);
                out.extend_from_slice(&payload[cursor..cursor + chunk_len]);
                cursor += chunk_len;
                remaining -= chunk_len;
            }
        }
    } else if include_soa {
        encode_soa_authority(&params.question.name, &mut out)?;
    }

    let edns_size = if params.edns_udp_size == 0 {
        EDNS_UDP_PAYLOAD
    } else {
        params.edns_udp_size
    };
    encode_opt_record_with_size(&mut out, edns_size)?;

    Ok(out)
}

fn encode_soa_authority(qname: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
    // Use last 3 labels as zone apex when available (e.g. t.example.com.), else qname.
    let trimmed = qname.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    let zone = if labels.len() >= 3 {
        format!("{}.", labels[labels.len() - 3..].join("."))
    } else {
        format!("{}.", trimmed)
    };
    let mname = if labels.len() >= 2 {
        format!("ns1.{}.", labels[labels.len() - 2..].join("."))
    } else {
        zone.clone()
    };
    let rname = if labels.len() >= 2 {
        format!("a.{}.", labels[labels.len() - 2..].join("."))
    } else {
        zone.clone()
    };

    let mut rdata = Vec::with_capacity(64);
    encode_name(&mname, &mut rdata)?;
    encode_name(&rname, &mut rdata)?;
    write_u32(&mut rdata, 1); // serial
    write_u32(&mut rdata, 3600); // refresh
    write_u32(&mut rdata, 600); // retry
    write_u32(&mut rdata, 86400); // expire
    write_u32(&mut rdata, 0); // minimum = 0 (do not negative-cache)

    encode_name(&zone, out)?;
    write_u16(out, 6); // RR_SOA
    write_u16(out, 1); // CLASS_IN
    write_u32(out, 0); // TTL = 0 (do not negative-cache)
    write_u16(out, rdata.len() as u16);
    out.extend_from_slice(&rdata);
    Ok(())
}

pub fn decode_response(packet: &[u8]) -> Option<Vec<u8>> {
    let header = parse_header(packet)?;
    if !header.is_response {
        return None;
    }
    let rcode = header.rcode?;
    if rcode != Rcode::Ok {
        return None;
    }
    if header.ancount != 1 {
        return None;
    }

    let mut offset = header.offset;
    for _ in 0..header.qdcount {
        let (_, new_offset) = parse_name_raw(packet, offset).ok()?;
        offset = new_offset;
        if offset + 4 > packet.len() {
            return None;
        }
        offset += 4;
    }

    let (_, new_offset) = parse_name_raw(packet, offset).ok()?;
    offset = new_offset;
    if offset + 10 > packet.len() {
        return None;
    }
    let qtype = read_u16(packet, offset)?;
    offset += 2;
    let _qclass = read_u16(packet, offset)?;
    offset += 2;
    let _ttl = read_u32(packet, offset)?;
    offset += 4;
    let rdlen = read_u16(packet, offset)? as usize;
    offset += 2;
    if offset + rdlen > packet.len() || rdlen < 1 {
        return None;
    }
    if qtype != RR_TXT {
        return None;
    }

    let mut remaining = rdlen;
    let mut cursor = offset;
    let mut out = Vec::with_capacity(rdlen);
    while remaining > 0 {
        let txt_len = packet[cursor] as usize;
        cursor += 1;
        remaining -= 1;
        if txt_len > remaining {
            return None;
        }
        out.extend_from_slice(&packet[cursor..cursor + txt_len]);
        cursor += txt_len;
        remaining -= txt_len;
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

pub fn is_response(packet: &[u8]) -> bool {
    parse_header(packet)
        .map(|header| header.is_response)
        .unwrap_or(false)
}

/// Unpack a Multi-Packet QUIC Batch TXT payload (`"SB" + count(u8) + [u16be len + pkt]*`)
/// into disjoint `(start, len)` byte ranges for zero-copy in-place decryption.
pub fn unpack_batch_ranges(raw: &[u8]) -> Vec<(usize, usize)> {
    if raw.len() >= 5 && raw[0] == BATCH_RESPONSE_MAGIC[0] && raw[1] == BATCH_RESPONSE_MAGIC[1] {
        let count = raw[2] as usize;
        if (1..=64).contains(&count) {
            let mut cursor = 3usize;
            let mut ranges = Vec::with_capacity(count);
            let mut valid = true;
            for _ in 0..count {
                if cursor + 2 > raw.len() {
                    valid = false;
                    break;
                }
                let len = u16::from_be_bytes([raw[cursor], raw[cursor + 1]]) as usize;
                cursor += 2;
                if len == 0 || cursor + len > raw.len() {
                    valid = false;
                    break;
                }
                ranges.push((cursor, len));
                cursor += len;
            }
            if valid && cursor == raw.len() {
                return ranges;
            }
        }
    }
    vec![(0, raw.len())]
}

/// Unpack a Multi-Packet QUIC Batch TXT payload (`"SB" + count(u8) + [u16be len + pkt]*`).
/// Falls back to returning the single raw slice if it is not a strictly valid batch.
pub fn unpack_batch_payload(raw: &[u8]) -> Vec<&[u8]> {
    unpack_batch_ranges(raw)
        .into_iter()
        .map(|(start, len)| &raw[start..start + len])
        .collect()
}

fn encode_opt_record_with_size(out: &mut Vec<u8>, edns_size: u16) -> Result<(), DnsError> {
    out.push(0);
    write_u16(out, RR_OPT);
    write_u16(out, edns_size);
    write_u32(out, 0);
    write_u16(out, 0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::encode_response;
    use crate::types::{Question, ResponseParams, CLASS_IN, EDNS_UDP_PAYLOAD, RR_TXT};

    #[test]
    fn encode_response_rejects_large_payload() {
        let question = Question {
            name: "a.test.com.".to_string(),
            raw_labels: Vec::new(),
            qtype: RR_TXT,
            qclass: CLASS_IN,
        };
        let payload = vec![0u8; u16::MAX as usize];
        let params = ResponseParams {
            id: 0x1234,
            rd: false,
            cd: false,
            question: &question,
            payload: Some(&payload),
            rcode: None,
            edns_udp_size: EDNS_UDP_PAYLOAD,
            tc: false,
        };
        assert!(encode_response(&params).is_err());
    }
}
