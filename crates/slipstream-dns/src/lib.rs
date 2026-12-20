mod base32;
pub mod base64ci;
pub mod cobs255;
mod codec;
mod dots;
mod name;
mod types;
mod wire;

pub use base32::{decode as base32_decode, encode as base32_encode, Base32Error};
pub use base64ci::{
    decode as base64ci_decode, encode as base64ci_encode, Base64CiError, BASE64_CI_ALPHABET,
    BASE64_CI_PREFIX,
};
pub use cobs255::{
    decode as cobs255_decode, encode as cobs255_encode, Cobs255Error, BASE32_BATCH_PREFIX,
    BASE64_CI_BATCH_PREFIX, BASE64_CI_TCP_BATCH_PREFIX, COBS255_BATCH_PREFIX,
    COBS255_TCP_BATCH_PREFIX,
};
pub use codec::{
    decode_query, decode_query_with_domains, decode_response, encode_query, encode_query_raw,
    encode_query_with_edns, encode_response, is_response, unpack_batch_payload,
    unpack_batch_ranges,
};
pub use dots::{dotify, undotify, MAX_LABEL_LEN};
pub use name::raw_labels_wire_len;
pub use types::{
    DecodeQueryError, DecodedQuery, DnsError, QueryParams, Question, Rcode, ResponseParams,
    BATCH_RESPONSE_MAGIC, CLASS_IN, EDNS_UDP_PAYLOAD, EDNS_UDP_PAYLOAD_LARGE, RR_A, RR_OPT, RR_TXT,
};

pub fn build_qname(payload: &[u8], domain: &str) -> Result<String, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let max_payload = max_payload_len_for_domain(domain)?;
    if payload.len() > max_payload {
        return Err(DnsError::new("payload too large for domain"));
    }
    let base32 = base32_encode(payload);
    let dotted = dotify(&base32);
    Ok(format!("{}.{}.", dotted, domain))
}

pub fn build_qname_base64ci(payload: &[u8], domain: &str) -> Result<String, DnsError> {
    build_qname_base64ci_with_prefix(payload, domain, BASE64_CI_PREFIX)
}

pub fn build_qname_base64ci_batch(payload: &[u8], domain: &str) -> Result<String, DnsError> {
    build_qname_base64ci_with_prefix(payload, domain, BASE64_CI_BATCH_PREFIX)
}

pub fn build_qname_base64ci_tcp_batch(payload: &[u8], domain: &str) -> Result<String, DnsError> {
    build_qname_base64ci_with_prefix(payload, domain, BASE64_CI_TCP_BATCH_PREFIX)
}

fn build_qname_base64ci_with_prefix(
    payload: &[u8],
    domain: &str,
    prefix: u8,
) -> Result<String, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let max_payload = max_payload_len_base64ci(domain)?;
    if payload.len() > max_payload {
        return Err(DnsError::new("payload too large for domain"));
    }
    let encoded = base64ci_encode(payload);
    let mut prefixed = String::with_capacity(1 + encoded.len());
    prefixed.push(prefix as char);
    prefixed.push_str(&encoded);
    let dotted = dotify(&prefixed);
    Ok(format!("{}.{}.", dotted, domain))
}

pub fn build_qname_base32_batch(payload: &[u8], domain: &str) -> Result<String, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let max_payload = max_payload_len_base32_batch(domain)?;
    if payload.len() > max_payload {
        return Err(DnsError::new("payload too large for domain"));
    }
    let encoded = base32_encode(payload);
    let mut prefixed = String::with_capacity(1 + encoded.len());
    prefixed.push(BASE32_BATCH_PREFIX as char);
    prefixed.push_str(&encoded);
    let dotted = dotify(&prefixed);
    Ok(format!("{}.{}.", dotted, domain))
}

pub fn build_qname_cobs255_labels(payload: &[u8], domain: &str) -> Result<Vec<Vec<u8>>, DnsError> {
    build_qname_cobs255_labels_with_prefix(payload, domain, COBS255_BATCH_PREFIX)
}

pub fn build_qname_cobs255_tcp_labels(
    payload: &[u8],
    domain: &str,
) -> Result<Vec<Vec<u8>>, DnsError> {
    build_qname_cobs255_labels_with_prefix(payload, domain, COBS255_TCP_BATCH_PREFIX)
}

fn build_qname_cobs255_labels_with_prefix(
    payload: &[u8],
    domain: &str,
    prefix: u8,
) -> Result<Vec<Vec<u8>>, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let max_payload = max_payload_len_cobs255(domain)?;
    if payload.len() > max_payload {
        return Err(DnsError::new("payload too large for domain"));
    }
    let encoded = cobs255_encode(payload);
    let mut full = Vec::with_capacity(1 + encoded.len());
    full.push(prefix);
    full.extend_from_slice(&encoded);
    let mut labels: Vec<Vec<u8>> = full.chunks(MAX_LABEL_LEN).map(|c| c.to_vec()).collect();
    for part in domain.split('.').filter(|s| !s.is_empty()) {
        labels.push(part.as_bytes().to_vec());
    }
    Ok(labels)
}

pub fn max_payload_len_cobs255(domain: &str) -> Result<usize, DnsError> {
    let max_chars = max_undotted_chars_for_domain(domain)?;
    // Reserve 1 byte for '_' prefix + 1 byte for COBS overhead (always +1 for len <= 254).
    Ok(max_chars.saturating_sub(2).min(254))
}

pub fn build_probe64_qname(domain: &str, nonce: &str) -> Result<String, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let max_chars = max_undotted_chars_for_domain(domain)?;
    let header_len = 4 + BASE64_CI_ALPHABET.len();
    if max_chars < header_len {
        return Err(DnsError::new("domain too long for 9c64 probe"));
    }
    let rem = max_chars - header_len;
    let nonce_bytes: Vec<u8> = nonce
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_lowercase())
        .take(rem)
        .collect();
    let pad_len = rem - nonce_bytes.len();

    let mut unsplit = String::with_capacity(max_chars);
    unsplit.push_str("9c64");
    unsplit.push_str(std::str::from_utf8(BASE64_CI_ALPHABET).expect("BASE64_CI_ALPHABET is ASCII"));
    for i in 0..pad_len {
        unsplit.push(BASE64_CI_ALPHABET[i % BASE64_CI_ALPHABET.len()] as char);
    }
    for b in nonce_bytes {
        unsplit.push(b as char);
    }
    let dotted = dotify(&unsplit);
    Ok(format!("{}.{}.", dotted, domain))
}

/// Builds a single-packet `9r8.<raw_labels>.<nonce>.<domain>` probe covering all 219
/// non-alphanumeric bytes (`0x00..=0xFF` excluding `'.'`, `'0'..='9'`, `'a'..='z'`)
/// to verify 8-bit QNAME transparency bit-for-bit before enabling COBS-255.
pub fn build_probe_9r8_labels(
    domain: &str,
    nonce: &str,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    let nonce_clean: Vec<u8> = nonce
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let nonce_label = if nonce_clean.is_empty() {
        b"0".to_vec()
    } else {
        nonce_clean
    };

    // Reserve space for: "9r8." (4) + "." + nonce + "." + domain
    let fixed_len = 3 + 1 + 1 + nonce_label.len() + 1 + domain.len();
    if fixed_len + 16 > name::MAX_DNS_NAME_LEN {
        return Err(DnsError::new("domain too long for 9r8 probe"));
    }
    let avail_dotted = name::MAX_DNS_NAME_LEN - fixed_len;

    // Collect all 219 critical bytes (0x00..=0x2D, 0x2F..=0x7F minus 0-9/a-z, 0x80..=0xFF).
    let mut all_bytes = Vec::with_capacity(219);
    for b in 0u8..=255u8 {
        if b == b'.' || b.is_ascii_digit() || b.is_ascii_lowercase() {
            continue;
        }
        all_bytes.push(b);
    }

    // Fit into 55-byte labels within `avail_dotted`.
    let chunk_size = 55usize;
    let mut raw_labels: Vec<Vec<u8>> = Vec::new();
    let mut expected: Vec<u8> = Vec::new();
    let mut used = 0usize;
    for chunk in all_bytes.chunks(chunk_size) {
        let sep = if raw_labels.is_empty() { 0 } else { 1 };
        if used + sep >= avail_dotted {
            break;
        }
        let take = chunk.len().min(avail_dotted - used - sep);
        if take == 0 {
            break;
        }
        raw_labels.push(chunk[..take].to_vec());
        expected.extend_from_slice(&chunk[..take]);
        used += sep + take;
    }

    let mut labels = Vec::with_capacity(raw_labels.len() + 6);
    labels.push(b"9r8".to_vec());
    labels.extend(raw_labels);
    labels.push(nonce_label);
    for part in domain.split('.').filter(|s| !s.is_empty()) {
        labels.push(part.as_bytes().to_vec());
    }
    Ok((labels, expected))
}

pub fn max_undotted_chars_for_domain(domain: &str) -> Result<usize, DnsError> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Err(DnsError::new("domain must not be empty"));
    }
    if domain.len() > name::MAX_DNS_NAME_LEN {
        return Err(DnsError::new("domain too long"));
    }
    let max_dotted_len = name::MAX_DNS_NAME_LEN.saturating_sub(domain.len() + 1);
    if max_dotted_len == 0 {
        return Ok(0);
    }
    let mut max_chars = 0usize;
    for len in 1..=max_dotted_len {
        let dots = (len - 1) / MAX_LABEL_LEN;
        if len + dots > max_dotted_len {
            break;
        }
        max_chars = len;
    }
    Ok(max_chars)
}

pub fn max_payload_len_for_domain(domain: &str) -> Result<usize, DnsError> {
    let max_base32_len = max_undotted_chars_for_domain(domain)?;
    let mut max_payload = (max_base32_len * 5) / 8;
    while max_payload > 0 && base32_len(max_payload) > max_base32_len {
        max_payload -= 1;
    }
    Ok(max_payload)
}

pub fn max_payload_len_base32_batch(domain: &str) -> Result<usize, DnsError> {
    let max_base32_len = max_undotted_chars_for_domain(domain)?.saturating_sub(1);
    let mut max_payload = (max_base32_len * 5) / 8;
    while max_payload > 0 && base32_len(max_payload) > max_base32_len {
        max_payload -= 1;
    }
    Ok(max_payload)
}

pub fn max_payload_len_base64ci(domain: &str) -> Result<usize, DnsError> {
    let max_chars = max_undotted_chars_for_domain(domain)?;
    let max_data_chars = max_chars.saturating_sub(1); // reserve 1 byte for '8' prefix
    let mut max_payload = (max_data_chars * 6) / 8;
    while max_payload > 0 && base64ci_len(max_payload) > max_data_chars {
        max_payload -= 1;
    }
    Ok(max_payload)
}

fn base32_len(payload_len: usize) -> usize {
    if payload_len == 0 {
        return 0;
    }
    (payload_len * 8).div_ceil(5)
}

fn base64ci_len(payload_len: usize) -> usize {
    if payload_len == 0 {
        return 0;
    }
    (payload_len * 8).div_ceil(6)
}

#[cfg(test)]
mod tests {
    use super::{
        build_qname, build_qname_base64ci, decode_query, encode_query, max_payload_len_base64ci,
        max_payload_len_for_domain, DecodeQueryError, QueryParams, BASE64_CI_ALPHABET, CLASS_IN,
        RR_TXT,
    };

    #[test]
    fn build_qname_rejects_payload_overflow() {
        let domain = "test.com";
        let max_payload = max_payload_len_for_domain(domain).expect("max payload");
        let payload = vec![0u8; max_payload + 1];
        assert!(build_qname(&payload, domain).is_err());
    }

    #[test]
    fn build_qname_rejects_long_domain() {
        let domain = format!("{}.com", "a".repeat(260));
        let payload = vec![0u8; 1];
        assert!(build_qname(&payload, &domain).is_err());
    }

    #[test]
    fn base64ci_and_base32_round_trip_on_ten_char_domain() {
        let domain = "t.exmpl.io";
        assert_eq!(max_payload_len_for_domain(domain).unwrap(), 149);
        assert_eq!(max_payload_len_base64ci(domain).unwrap(), 178);
        assert_eq!(super::max_payload_len_cobs255(domain).unwrap(), 237);

        // Test COBS-255 round-trip with full 0x00..=0xFF including non-UTF8 and dots!
        let raw_payload: Vec<u8> = (0..237u8)
            .map(|i| i.wrapping_mul(17).wrapping_add(0x2E))
            .collect();
        let raw_labels = super::build_qname_cobs255_labels(&raw_payload, domain).unwrap();
        let raw_pkt =
            super::encode_query_raw(0x4321, &raw_labels, RR_TXT, CLASS_IN, true, false, 4096)
                .unwrap();
        let decoded = decode_query(&raw_pkt, domain).expect("decode cobs255");
        assert_eq!(decoded.payload, raw_payload);
        assert!(decoded.batch_ok);
        assert_eq!(decoded.client_edns_size, 4096);

        // Test SB batch response encode + decode_response + unpack_batch_payload on 8-bit QNAME!
        let mut batch = vec![b'S', b'B', 3];
        let p1 = vec![0xAAu8; 1200];
        let p2 = vec![0xBBu8; 1200];
        let p3 = vec![0xCCu8; 1100];
        for p in [&p1, &p2, &p3] {
            batch.extend_from_slice(&(p.len() as u16).to_be_bytes());
            batch.extend_from_slice(p);
        }
        let resp = super::encode_response(&super::ResponseParams {
            id: decoded.id,
            rd: decoded.rd,
            cd: decoded.cd,
            question: &decoded.question,
            payload: Some(&batch),
            rcode: None,
            edns_udp_size: 4096,
            tc: false,
        })
        .expect("encode 3509B batch resp");
        assert!(resp.len() < 3920);
        let resp_txt = super::decode_response(&resp).expect("decode 8-bit QNAME response");
        let unpacked = super::unpack_batch_payload(&resp_txt);
        assert_eq!(unpacked.len(), 3);
        assert_eq!(unpacked[0], &p1[..]);
        assert_eq!(unpacked[1], &p2[..]);
        assert_eq!(unpacked[2], &p3[..]);

        // Test 9r8 and 9big3850 probes
        let probe_bytes: Vec<u8> = vec![0x00, 0x01, 0x2D, 0x2F, 0x41, 0x61, 0x7F, 0x80, 0xFE, 0xFF];
        let r8_labels = vec![
            b"9r8".to_vec(),
            probe_bytes.clone(),
            b"abcd".to_vec(),
            b"t".to_vec(),
            b"exmpl".to_vec(),
            b"io".to_vec(),
        ];
        let r8_pkt =
            super::encode_query_raw(0x1111, &r8_labels, RR_TXT, CLASS_IN, true, false, 4096)
                .unwrap();
        match decode_query(&r8_pkt, domain) {
            Err(DecodeQueryError::ProbeReply {
                payload,
                edns_udp_size,
                ..
            }) => {
                assert_eq!(edns_udp_size, 4096);
                assert_eq!(&payload[..8], b"SLIP8OK:");
                assert_eq!(&payload[8..], &probe_bytes[..]);
            }
            other => panic!("expected 9r8 ProbeReply, got {:?}", other),
        }

        let big_labels = vec![
            b"9big3850".to_vec(),
            b"abcd".to_vec(),
            b"t".to_vec(),
            b"exmpl".to_vec(),
            b"io".to_vec(),
        ];
        let big_pkt =
            super::encode_query_raw(0x2222, &big_labels, RR_TXT, CLASS_IN, true, false, 4096)
                .unwrap();
        match decode_query(&big_pkt, domain) {
            Err(DecodeQueryError::ProbeReply {
                payload,
                edns_udp_size,
                ..
            }) => {
                assert_eq!(edns_udp_size, 4096);
                assert_eq!(payload.len(), 3850);
                assert_eq!(&payload[..8], b"SLIPBIG:");
            }
            other => panic!("expected 9big ProbeReply, got {:?}", other),
        }

        let payload178: Vec<u8> = (0..178u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(5))
            .collect();
        let qname = build_qname_base64ci(&payload178, domain).unwrap();
        assert!(qname.trim_end_matches('.').len() <= 253);
        let pkt = encode_query(&QueryParams {
            id: 0x1234,
            qname: &qname,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        })
        .unwrap();
        let decoded = decode_query(&pkt, domain).unwrap();
        assert_eq!(decoded.payload, payload178);

        let payload149: Vec<u8> = (0..149u8).collect();
        let qname32 = build_qname(&payload149, domain).unwrap();
        let pkt32 = encode_query(&QueryParams {
            id: 0x5678,
            qname: &qname32,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        })
        .unwrap();
        assert_eq!(decode_query(&pkt32, domain).unwrap().payload, payload149);
    }

    #[test]
    fn probes_return_expected_payloads() {
        let domain = "t.exmpl.io";
        let pkt9 = encode_query(&QueryParams {
            id: 1,
            qname: "9probe.abc123.t.exmpl.io.",
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        })
        .unwrap();
        match decode_query(&pkt9, domain) {
            Err(DecodeQueryError::ProbeReply { payload, .. }) => {
                assert_eq!(payload.len(), 900);
                assert!(payload.starts_with(b"SLIPOK9:"));
            }
            other => panic!("expected ProbeReply, got {:?}", other),
        }

        let a = std::str::from_utf8(&BASE64_CI_ALPHABET[..36]).unwrap();
        let b = std::str::from_utf8(&BASE64_CI_ALPHABET[36..]).unwrap();
        let q64 = format!("9c64.{}.{}.r1.{}.", a.to_ascii_uppercase(), b, domain);
        let pkt64 = encode_query(&QueryParams {
            id: 2,
            qname: &q64,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        })
        .unwrap();
        match decode_query(&pkt64, domain) {
            Err(DecodeQueryError::ProbeReply { payload, .. }) => {
                assert_eq!(payload, b"SLIP64OK");
            }
            other => panic!("expected SLIP64OK, got {:?}", other),
        }
    }
}
