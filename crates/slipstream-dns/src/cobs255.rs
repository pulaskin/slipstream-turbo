use std::fmt;

/// Single-byte prefix for raw 8-bit COBS-255 QNAME payloads (with batch-capable response).
/// Uses '_' (0x5F) which never collides with Base32 (a-z2-7), legacy Base64-CI ('8'), or '9*' probes.
pub const COBS255_BATCH_PREFIX: u8 = b'_';
/// Single-byte prefix for Base64-CI QNAME payloads with batch-capable response.
pub const BASE64_CI_BATCH_PREFIX: u8 = b'1';
/// Single-byte prefix for Base32 QNAME payloads with batch-capable response.
pub const BASE32_BATCH_PREFIX: u8 = b'0';
/// Single-byte prefix for COBS-255 QNAME payloads with Adaptive TC=1 -> TCP/53 Big-Batch (~42KB).
pub const COBS255_TCP_BATCH_PREFIX: u8 = b'~';
/// Single-byte prefix for Base64-CI QNAME payloads with Adaptive TC=1 -> TCP/53 Big-Batch (~42KB).
pub const BASE64_CI_TCP_BATCH_PREFIX: u8 = b'!';

/// Forbidden byte in DNS label serialization when splitting on dots.
const DELIM: u8 = b'.';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cobs255Error {
    message: &'static str,
}

impl fmt::Display for Cobs255Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for Cobs255Error {}

/// Encode arbitrary bytes into bytes guaranteed to contain NO `b'.'` (`0x2E`).
/// Uses classic COBS over `byte ^ 0x2E`, then XORs output back with `0x2E`.
/// Overhead is exactly +1 byte for inputs of length 1..=254.
pub fn encode(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() + input.len() / 254 + 2);
    let mut code_idx = 0usize;
    out.push(0); // placeholder for code byte
    let mut code: u8 = 1;

    for &raw in input {
        let b = raw ^ DELIM;
        if b == 0 {
            out[code_idx] = code ^ DELIM;
            code_idx = out.len();
            out.push(0);
            code = 1;
        } else {
            out.push(raw); // (raw ^ DELIM) ^ DELIM == raw, and raw != DELIM!
            code += 1;
            if code == 0xFF {
                out[code_idx] = code ^ DELIM;
                code_idx = out.len();
                out.push(0);
                code = 1;
            }
        }
    }
    out[code_idx] = code ^ DELIM;
    out
}

/// Decode bytes encoded with [`encode`].
pub fn decode(input: &[u8]) -> Result<Vec<u8>, Cobs255Error> {
    if input.is_empty() {
        return Err(Cobs255Error {
            message: "empty cobs255 payload",
        });
    }
    let mut out = Vec::with_capacity(input.len());
    let mut idx = 0usize;
    while idx < input.len() {
        let code = input[idx] ^ DELIM;
        if code == 0 {
            return Err(Cobs255Error {
                message: "unexpected delimiter byte in cobs255",
            });
        }
        idx += 1;
        let run = (code - 1) as usize;
        if idx + run > input.len() {
            return Err(Cobs255Error {
                message: "truncated cobs255 block",
            });
        }
        for &raw in &input[idx..idx + run] {
            if raw == DELIM {
                return Err(Cobs255Error {
                    message: "raw delimiter inside cobs255 data",
                });
            }
            out.push(raw);
        }
        idx += run;
        if code < 0xFF && idx < input.len() {
            out.push(DELIM);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_256_bytes_and_edge_cases() {
        // 1. All 256 byte values in one payload (256 > 254 tests 0xFF block splitting too)
        let all: Vec<u8> = (0u8..=255u8).collect();
        let enc = encode(&all);
        assert!(!enc.contains(&b'.'));
        assert_eq!(decode(&enc).unwrap(), all);

        // 2. All dots
        let dots = vec![b'.'; 64];
        let enc_dots = encode(&dots);
        assert!(!enc_dots.contains(&b'.'));
        assert_eq!(enc_dots.len(), 65);
        assert_eq!(decode(&enc_dots).unwrap(), dots);

        // 3. No dots, 236 bytes -> exact +1 byte overhead = 237 bytes
        let nodots: Vec<u8> = (0..236u8)
            .map(|i| if i == b'.' { b'X' } else { i })
            .collect();
        let enc_no = encode(&nodots);
        assert!(!enc_no.contains(&b'.'));
        assert_eq!(enc_no.len(), 237);
        assert_eq!(decode(&enc_no).unwrap(), nodots);

        // 4. Random-like mixed payloads of lengths 1..=236
        for len in 1..=236usize {
            let data: Vec<u8> = (0..len)
                .map(|i| ((i * 73 + len * 19) & 0xFF) as u8)
                .collect();
            let e = encode(&data);
            assert!(!e.contains(&b'.'));
            assert!(e.len() <= len + 1);
            assert_eq!(decode(&e).unwrap(), data);
        }
    }
}
