//! Vault sizes as people type them, shared by the CLI and the window.

/// The smallest vault, in bytes.
pub const MIN_SIZE: u64 = 8 << 20;

/// Parses `64M`, `1G`, `512K` or plain bytes; the result is whole 512-byte sectors and at least 8 MiB.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let upper = text.trim().to_ascii_uppercase();
    let not_a_size = || format!("{text:?} is not a size like 64M or 1G");
    let (digits, shift) = match upper.char_indices().last() {
        Some((i, unit)) if unit.is_ascii_alphabetic() => {
            let shift = match unit {
                'K' => 10,
                'M' => 20,
                'G' => 30,
                'T' => 40,
                _ => return Err(not_a_size()),
            };
            (&upper[..i], shift)
        }
        _ => (upper.as_str(), 0),
    };
    let size = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1u64 << shift))
        .ok_or_else(not_a_size)?;
    if size < MIN_SIZE || size % 512 != 0 {
        return Err(format!(
            "size must be a multiple of 512 bytes and at least {} MiB",
            MIN_SIZE >> 20
        ));
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("64M"), Ok(64 << 20));
        assert_eq!(parse_size("1g"), Ok(1 << 30));
        assert_eq!(parse_size("8192K"), Ok(8 << 20));
        assert_eq!(parse_size("2T"), Ok(2 << 40));
        assert_eq!(parse_size("16777216"), Ok(16 << 20));
    }

    #[test]
    fn rejects_bad_sizes() {
        for text in ["", "M", "1.5G", "-1G", "4M", "8388609", "99999999999T"] {
            assert!(parse_size(text).is_err(), "{text:?} should be rejected");
        }
    }
}
