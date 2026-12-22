//! iSCSI text keys (RFC 7143 §6): `key=value` pairs, each terminated by a NUL byte.

pub type Pairs = Vec<(String, String)>;

/// Parses a data segment; entries without `=` are dropped.
pub fn parse(data: &[u8]) -> Pairs {
    data.split(|&b| b == 0)
        .filter_map(|entry| {
            let entry = String::from_utf8_lossy(entry);
            let (key, value) = entry.split_once('=')?;
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

pub fn encode(pairs: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in pairs {
        out.extend_from_slice(key.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trips_encode() {
        let pairs = vec![
            (
                "InitiatorName".to_owned(),
                "iqn.1991-05.com.microsoft:pc".to_owned(),
            ),
            ("AuthMethod".to_owned(), "None,CHAP".to_owned()),
        ];
        assert_eq!(parse(&encode(&pairs)), pairs);
    }

    #[test]
    fn parse_ignores_padding_and_malformed_entries() {
        let parsed = parse(b"A=1\0junk\0B=x=y\0\0\0");
        assert_eq!(
            parsed,
            vec![
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "x=y".to_owned())
            ]
        );
    }
}
