use std::fmt;

/// 64 case-insensitive DNS-safe printable ASCII characters (no A-Z, no '.', no quotes/backslash).
/// Exact 6 bits per character (+20% raw density / +25-32% QUIC payload over Base32).
pub const BASE64_CI_ALPHABET: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789-_!#$%&()*+,/:;<=>?@[]^{|}~`";

/// Prefix byte prepended to Base64-CI QNAMEs (never occurs in Base32 [A-Za-z2-7]).
pub const BASE64_CI_PREFIX: u8 = b'8';

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base64CiError {
    message: String,
}

impl Base64CiError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for Base64CiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for Base64CiError {}

const DECODE_TABLE: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 64 {
        let ch = BASE64_CI_ALPHABET[i];
        table[ch as usize] = i as u8;
        if ch >= b'a' && ch <= b'z' {
            table[(ch - b'a' + b'A') as usize] = i as u8;
        }
        i += 1;
    }
    table
};

pub fn encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = (input.len() * 8).div_ceil(6);
    let mut out = Vec::with_capacity(out_len);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        acc = (acc << 8) | (byte as u32);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            let idx = ((acc >> bits) & 0x3F) as usize;
            out.push(BASE64_CI_ALPHABET[idx]);
        }
    }
    if bits > 0 {
        let idx = ((acc << (6 - bits)) & 0x3F) as usize;
        out.push(BASE64_CI_ALPHABET[idx]);
    }
    String::from_utf8(out).expect("BASE64_CI_ALPHABET is ASCII")
}

pub fn decode(input: &str) -> Result<Vec<u8>, Base64CiError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Base64CiError::new("invalid base64ci length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 6) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        let val = DECODE_TABLE[b as usize];
        if val == 0xFF {
            return Err(Base64CiError::new("invalid base64ci character"));
        }
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, encode, BASE64_CI_ALPHABET};

    #[test]
    fn alphabet_is_unique_64_and_dot_free() {
        let mut seen = [false; 256];
        for &b in BASE64_CI_ALPHABET {
            assert_ne!(b, b'.');
            assert!((0x21..=0x7E).contains(&b));
            let low = b.to_ascii_lowercase();
            assert!(!seen[low as usize], "duplicate char {}", low as char);
            seen[low as usize] = true;
        }
    }

    #[test]
    fn round_trip_all_lengths_and_case_folding() {
        for len in 0..=180 {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
            let enc = encode(&data);
            assert_eq!(decode(&enc).unwrap(), data);
            // Simulate DNS 0x20 case randomization
            let flipped: String = enc
                .bytes()
                .enumerate()
                .map(|(i, b)| {
                    if i % 2 == 0 {
                        b.to_ascii_uppercase() as char
                    } else {
                        b.to_ascii_lowercase() as char
                    }
                })
                .collect();
            assert_eq!(decode(&flipped).unwrap(), data);
        }
    }
}
