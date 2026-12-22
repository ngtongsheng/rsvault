//! One-way CHAP, target side (RFC 7143 §12.1.3, RFC 1994): the initiator proves it holds the secret the
//! service gave its own initiator connection. MD5 (RFC 1321) is written out here because CHAP needs it and no
//! MD5 crate is in the tree; CHAP uses it only as a keyed response over a fresh random challenge, where MD5's
//! collision weakness does not apply.

use zeroize::Zeroizing;

use super::login::LoginFailure;
use super::text::Pairs;

/// `CHAP_A` value for MD5, the only algorithm offered.
const CHAP_MD5: &str = "5";
const CHALLENGE_LEN: usize = 16;
const DIGEST_LEN: usize = 16;

/// The credential an initiator must prove it holds to open a normal session.
#[derive(Clone)]
pub struct Chap {
    pub username: String,
    pub secret: Zeroizing<String>,
}

enum State {
    AwaitingAlgorithm,
    Challenged {
        id: u8,
        challenge: [u8; CHALLENGE_LEN],
    },
    Authenticated,
}

/// One connection's CHAP exchange. Any step out of order, an unsupported algorithm, a mutual-CHAP request or a
/// wrong answer fails the login; there is no second try on the same connection.
pub struct Exchange {
    state: State,
}

impl Default for Exchange {
    fn default() -> Self {
        Self {
            state: State::AwaitingAlgorithm,
        }
    }
}

impl Exchange {
    pub fn is_authenticated(&self) -> bool {
        matches!(self.state, State::Authenticated)
    }

    /// Answers the `CHAP_*` keys of one login request.
    pub fn answer(
        &mut self,
        chap: &Chap,
        keys: &[(String, String)],
    ) -> Result<Pairs, LoginFailure> {
        let get = |wanted: &str| {
            keys.iter()
                .find(|(key, _)| key == wanted)
                .map(|(_, value)| value.as_str())
        };
        match self.state {
            State::AwaitingAlgorithm => {
                let algorithms = get("CHAP_A").ok_or(LoginFailure::AuthenticationFailed)?;
                if keys.len() != 1 || !algorithms.split(',').any(|a| a == CHAP_MD5) {
                    return Err(LoginFailure::AuthenticationFailed);
                }
                let mut random = [0; 1 + CHALLENGE_LEN];
                getrandom::fill(&mut random).map_err(|_| LoginFailure::TargetError)?;
                let id = random[0];
                let mut challenge = [0; CHALLENGE_LEN];
                challenge.copy_from_slice(&random[1..]);
                self.state = State::Challenged { id, challenge };
                Ok(vec![
                    ("CHAP_A".to_owned(), CHAP_MD5.to_owned()),
                    ("CHAP_I".to_owned(), id.to_string()),
                    ("CHAP_C".to_owned(), encode_hex(&challenge)),
                ])
            }
            State::Challenged { id, challenge } => {
                // Exactly CHAP_N and CHAP_R: a CHAP_I or CHAP_C here would ask for mutual CHAP, which is not offered.
                let (Some(name), Some(answer), 2) = (get("CHAP_N"), get("CHAP_R"), keys.len())
                else {
                    return Err(LoginFailure::AuthenticationFailed);
                };
                let answer = decode_hex(answer).ok_or(LoginFailure::AuthenticationFailed)?;
                let expected = response(id, chap.secret.as_bytes(), &challenge);
                // Both checks always run, so a wrong name and a wrong response cost the same.
                let name_ok = name == chap.username;
                let answer_ok = constant_time_eq(&expected, &answer);
                if !(name_ok & answer_ok) {
                    return Err(LoginFailure::AuthenticationFailed);
                }
                self.state = State::Authenticated;
                Ok(Pairs::new())
            }
            State::Authenticated => Err(LoginFailure::AuthenticationFailed),
        }
    }
}

/// The CHAP response: MD5 over the identifier, the secret and the challenge.
pub fn response(id: u8, secret: &[u8], challenge: &[u8]) -> [u8; DIGEST_LEN] {
    let mut message = Zeroizing::new(Vec::with_capacity(1 + secret.len() + challenge.len()));
    message.push(id);
    message.extend_from_slice(secret);
    message.extend_from_slice(challenge);
    md5(&message)
}

/// Hex with the `0x` prefix, the encoding this target sends and accepts.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::from("0x");
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// A `0x`-prefixed 16-byte value; base64 and other lengths are refused.
pub fn decode_hex(text: &str) -> Option<[u8; DIGEST_LEN]> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.len() != 2 * DIGEST_LEN || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; DIGEST_LEN];
    for (slot, pair) in out.iter_mut().zip(digits.as_bytes().as_chunks::<2>().0) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn constant_time_eq(a: &[u8; DIGEST_LEN], b: &[u8; DIGEST_LEN]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Per-step left rotations (RFC 1321 §3.4).
const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// `floor(abs(sin(i + 1)) * 2^32)` (RFC 1321 §3.4).
const SINES: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// MD5 digest of `message` (RFC 1321). The padded copy holds the secret, so it is zeroised.
pub fn md5(message: &[u8]) -> [u8; DIGEST_LEN] {
    let mut padded = Zeroizing::new(message.to_vec());
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(message.len() as u64).wrapping_mul(8).to_le_bytes());
    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for block in padded.as_chunks::<64>().0 {
        let mut words = Zeroizing::new([0u32; 16]);
        for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for (step, (&sine, &shift)) in SINES.iter().zip(&SHIFTS).enumerate() {
            let (mix, index) = match step / 16 {
                0 => ((b & c) | (!b & d), step),
                1 => ((d & b) | (!d & c), (5 * step + 1) % 16),
                2 => (b ^ c ^ d, (3 * step + 5) % 16),
                _ => (c ^ (b | !d), (7 * step) % 16),
            };
            let rotated = a
                .wrapping_add(mix)
                .wrapping_add(sine)
                .wrapping_add(words[index])
                .rotate_left(shift);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rotated);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut digest = [0; DIGEST_LEN];
    for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = word.to_le_bytes();
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        encode_hex(bytes)[2..].to_owned()
    }

    /// RFC 1321 appendix A.5.
    #[test]
    fn md5_matches_rfc_1321_test_suite() {
        let suite: [(&str, &str); 7] = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, digest) in suite {
            assert_eq!(hex(&md5(input.as_bytes())), digest, "MD5({input:?})");
        }
    }

    fn chap() -> Chap {
        Chap {
            username: "iqn.2026-12.local.rsvault:test".to_owned(),
            secret: Zeroizing::new("0123456789abcdef".to_owned()),
        }
    }

    fn keys(pairs: &[(&str, &str)]) -> Pairs {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn value<'a>(pairs: &'a Pairs, key: &str) -> &'a str {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap()
    }

    /// Runs the challenge step and returns the exchange with the response a holder of `secret` would send.
    fn challenged(secret: &str) -> (Exchange, String) {
        let mut exchange = Exchange::default();
        let challenge = exchange
            .answer(&chap(), &keys(&[("CHAP_A", "7,5")]))
            .unwrap();
        assert_eq!(value(&challenge, "CHAP_A"), "5");
        let id: u8 = value(&challenge, "CHAP_I").parse().unwrap();
        let c = decode_hex(value(&challenge, "CHAP_C")).unwrap();
        (exchange, encode_hex(&response(id, secret.as_bytes(), &c)))
    }

    #[test]
    fn the_right_response_authenticates() {
        let (mut exchange, answer) = challenged("0123456789abcdef");
        assert!(!exchange.is_authenticated());
        let reply = exchange
            .answer(
                &chap(),
                &keys(&[("CHAP_N", &chap().username), ("CHAP_R", &answer)]),
            )
            .unwrap();
        assert!(reply.is_empty(), "one-way CHAP sends nothing back");
        assert!(exchange.is_authenticated());
    }

    #[test]
    fn a_wrong_secret_or_name_is_refused() {
        let (mut exchange, answer) = challenged("0123456789abcdeX");
        let refused = exchange.answer(
            &chap(),
            &keys(&[("CHAP_N", &chap().username), ("CHAP_R", &answer)]),
        );
        assert_eq!(refused, Err(LoginFailure::AuthenticationFailed));
        assert!(!exchange.is_authenticated());

        let (mut exchange, answer) = challenged("0123456789abcdef");
        let refused = exchange.answer(
            &chap(),
            &keys(&[("CHAP_N", "iqn.other"), ("CHAP_R", &answer)]),
        );
        assert_eq!(refused, Err(LoginFailure::AuthenticationFailed));
    }

    #[test]
    fn mutual_chap_and_bad_encodings_are_refused() {
        let (mut exchange, answer) = challenged("0123456789abcdef");
        let mutual = keys(&[
            ("CHAP_N", &chap().username),
            ("CHAP_R", &answer),
            ("CHAP_I", "1"),
            ("CHAP_C", "0x00"),
        ]);
        assert_eq!(
            exchange.answer(&chap(), &mutual),
            Err(LoginFailure::AuthenticationFailed)
        );

        let (mut exchange, answer) = challenged("0123456789abcdef");
        let base64 = format!("0b{}", &answer[2..]);
        let refused = exchange.answer(
            &chap(),
            &keys(&[("CHAP_N", &chap().username), ("CHAP_R", &base64)]),
        );
        assert_eq!(refused, Err(LoginFailure::AuthenticationFailed));
        assert_eq!(decode_hex("0x00"), None);
    }

    #[test]
    fn a_response_before_the_challenge_or_without_md5_is_refused() {
        let mut exchange = Exchange::default();
        let early = keys(&[("CHAP_N", "n"), ("CHAP_R", &encode_hex(&[0; 16]))]);
        assert_eq!(
            exchange.answer(&chap(), &early),
            Err(LoginFailure::AuthenticationFailed)
        );
        let mut exchange = Exchange::default();
        assert_eq!(
            exchange.answer(&chap(), &keys(&[("CHAP_A", "6,7")])),
            Err(LoginFailure::AuthenticationFailed)
        );
    }

    #[test]
    fn each_challenge_is_fresh() {
        let mut first = Exchange::default();
        let mut second = Exchange::default();
        let a = first.answer(&chap(), &keys(&[("CHAP_A", "5")])).unwrap();
        let b = second.answer(&chap(), &keys(&[("CHAP_A", "5")])).unwrap();
        assert_ne!(value(&a, "CHAP_C"), value(&b, "CHAP_C"));
    }
}
