//! UTF-8-safe byte accounting for model-facing text.
//!
//! Limits count the bytes a text occupies once serialized as a JSON string
//! (the form it takes in a tool result, a RAP callback and the provider
//! request), so a page full of quotes or control characters cannot exceed
//! its budget through escaping.

/// Bytes `c` occupies inside a JSON string, as `serde_json` escapes it.
pub fn json_char_len(c: char) -> u64 {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8() as u64,
    }
}

/// Bytes `s` occupies inside a JSON string, excluding the quotes.
pub fn json_len(s: &str) -> u64 {
    s.chars().map(json_char_len).sum()
}

/// The longest prefix of `s` (ending on a character boundary) whose JSON
/// length is at most `budget`. Returns the prefix's length in bytes of `s`
/// and its JSON length.
pub fn json_prefix(s: &str, budget: u64) -> (usize, u64) {
    let mut used = 0;
    for (i, c) in s.char_indices() {
        let len = json_char_len(c);
        if used + len > budget {
            return (i, used);
        }
        used += len;
    }
    (s.len(), used)
}

/// The longest prefix of `bytes` that is valid UTF-8, and whether what
/// follows it is an invalid sequence (as opposed to a sequence cut short at
/// the end of `bytes`, or nothing).
pub fn utf8_prefix(bytes: &[u8]) -> (&str, bool) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s, false),
        Err(e) => {
            let valid = &bytes[..e.valid_up_to()];
            let text = std::str::from_utf8(valid).expect("bug: valid_up_to is a UTF-8 boundary");
            (text, e.error_len().is_some())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_lengths_match_serde_json() {
        for s in [
            "plain",
            "quote\"back\\slash",
            "tab\tnl\ncr\r",
            "\u{1}\u{1f}",
            "héllo ✓ 🦀",
        ] {
            let serialized = serde_json::to_string(s).expect("serialize");
            assert_eq!(json_len(s), serialized.len() as u64 - 2, "{s:?}");
        }
    }

    #[test]
    fn prefixes_end_on_character_boundaries() {
        assert_eq!(json_prefix("a\"b", 2), (1, 1));
        assert_eq!(json_prefix("a\"b", 3), (2, 3));
        assert_eq!(json_prefix("é", 1), (0, 0));
        assert_eq!(utf8_prefix(b"ab\xc3"), ("ab", false));
        assert_eq!(utf8_prefix(b"ab\xffc"), ("ab", true));
    }
}
