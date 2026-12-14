pub const MAX_LABEL_LEN: usize = 63;

pub fn dotify(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let bytes = input.as_bytes();
    let dots = (bytes.len() - 1) / MAX_LABEL_LEN;
    let mut out = Vec::with_capacity(bytes.len() + dots);
    for (idx, chunk) in bytes.chunks(MAX_LABEL_LEN).enumerate() {
        if idx > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(chunk);
    }

    String::from_utf8(out).unwrap_or_default()
}

pub fn undotify(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b != b'.' {
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::dotify;

    #[test]
    fn dotify_skips_trailing_dot_for_exact_segments() {
        let input = "A".repeat(63);
        let dotted = dotify(&input);
        assert_eq!(dotted, input);
        assert!(!dotted.ends_with('.'));
    }

    #[test]
    fn dotify_inserts_between_segments() {
        let input = "A".repeat(126);
        let dotted = dotify(&input);
        let expected = format!("{}.{}", "A".repeat(63), "A".repeat(63));
        assert_eq!(dotted, expected);
        assert!(!dotted.ends_with('.'));
    }
}
