//! Login key negotiation (RFC 7143 §6, §13). The target never offers keys; it answers what the
//! initiator offers, choosing the simplest mode it supports: CHAP for normal sessions (none for discovery,
//! which serves only the target name), no digests, one connection, ERL 0, InitialR2T=Yes so every write
//! beyond immediate data is solicited with R2T.

use super::text::Pairs;

/// What this target accepts per data segment, declared to the initiator.
pub const TARGET_MAX_RECV_DATA_SEGMENT_LENGTH: u32 = 262_144;
const TARGET_MAX_BURST_LENGTH: u32 = 262_144;
const TARGET_FIRST_BURST_LENGTH: u32 = 65_536;
/// Smallest segment or burst length RFC 7143 allows.
const MIN_LENGTH: u32 = 512;
/// Highest value RFC 7143 allows for the length keys.
const MAX_LENGTH: u32 = 0x00ff_ffff;
pub const TARGET_PORTAL_GROUP_TAG: &str = "1";
/// Login stage 0, where authentication happens.
pub const STAGE_SECURITY: u8 = 0;

/// Operational values in force once the session reaches full feature phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// The initiator's MaxRecvDataSegmentLength: the cap on each Data-In segment we send.
    pub max_send_data_segment_length: u32,
    pub max_burst_length: u32,
    pub first_burst_length: u32,
    pub immediate_data: bool,
}

impl Default for Params {
    /// RFC 7143 defaults, used for any key the initiator never offers.
    fn default() -> Self {
        Self {
            max_send_data_segment_length: 8192,
            max_burst_length: 262_144,
            first_burst_length: 65_536,
            immediate_data: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionType {
    Discovery,
    #[default]
    Normal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginFailure {
    AuthenticationFailed,
    TargetNotFound,
    MissingParameter,
    Unsupported,
    TargetError,
}

impl LoginFailure {
    /// Status-Class and Status-Detail for the login response (RFC 7143 §11.13.5).
    pub fn status(self) -> (u8, u8) {
        match self {
            Self::AuthenticationFailed => (0x02, 0x01),
            Self::TargetNotFound => (0x02, 0x03),
            Self::MissingParameter => (0x02, 0x07),
            Self::Unsupported => (0x02, 0x00),
            Self::TargetError => (0x03, 0x00),
        }
    }
}

#[derive(Debug, Default)]
pub struct Negotiation {
    pub params: Params,
    pub session_type: SessionType,
    pub initiator_name: Option<String>,
    target_name: Option<String>,
    declared_max_recv: bool,
    chap_chosen: bool,
}

impl Negotiation {
    /// Answers the keys of one login request, updating the negotiated state.
    pub fn answer(&mut self, offered: &[(String, String)]) -> Result<Pairs, LoginFailure> {
        let mut answers = Pairs::new();
        let mut auth_offer = None;
        for (key, value) in offered {
            let answer = match key.as_str() {
                "InitiatorName" => {
                    self.initiator_name = Some(value.clone());
                    continue;
                }
                "SessionType" => {
                    self.session_type = if value == "Discovery" {
                        SessionType::Discovery
                    } else {
                        SessionType::Normal
                    };
                    continue;
                }
                "TargetName" => {
                    self.target_name = Some(value.clone());
                    // Required in the first login response of a normal session.
                    answers.push(pair("TargetPortalGroupTag", TARGET_PORTAL_GROUP_TAG));
                    continue;
                }
                "InitiatorAlias" => continue,
                // Answered once SessionType, which may come later in the request, is known.
                "AuthMethod" => {
                    auth_offer = Some(value.as_str());
                    continue;
                }
                "HeaderDigest" | "DataDigest" if offers(value, "None") => "None".to_owned(),
                "HeaderDigest" | "DataDigest" => return Err(LoginFailure::Unsupported),
                "MaxRecvDataSegmentLength" => {
                    // Declarative key: an unusable value keeps the 8192 default.
                    if let Some(n) = length(value) {
                        self.params.max_send_data_segment_length = n;
                    }
                    answers.extend(self.declare_max_recv());
                    continue;
                }
                "MaxBurstLength" => negotiate_min(
                    value,
                    TARGET_MAX_BURST_LENGTH,
                    &mut self.params.max_burst_length,
                ),
                "FirstBurstLength" => negotiate_min(
                    value,
                    TARGET_FIRST_BURST_LENGTH,
                    &mut self.params.first_burst_length,
                ),
                "ImmediateData" => {
                    self.params.immediate_data = value == "Yes";
                    yes_no(self.params.immediate_data)
                }
                // Result function OR: our Yes wins, so all non-immediate write data is solicited.
                "InitialR2T" | "DataPDUInOrder" | "DataSequenceInOrder" => "Yes".to_owned(),
                "MaxConnections" | "MaxOutstandingR2T" => "1".to_owned(),
                "ErrorRecoveryLevel" | "DefaultTime2Retain" => "0".to_owned(),
                // Result function Maximum with our preference 0: the offer stands.
                "DefaultTime2Wait" => match value.parse::<u16>() {
                    Ok(n) => n.to_string(),
                    Err(_) => "Reject".to_owned(),
                },
                "IFMarker" | "OFMarker" => "No".to_owned(),
                "IFMarkInt" | "OFMarkInt" => "Irrelevant".to_owned(),
                _ => "NotUnderstood".to_owned(),
            };
            answers.push((key.clone(), answer));
        }
        if let Some(offer) = auth_offer {
            answers.push(pair("AuthMethod", self.choose_auth(offer)?));
        }
        Ok(answers)
    }

    /// A normal session serves the disk, so it must use CHAP; a discovery session needs none.
    fn choose_auth(&mut self, offer: &str) -> Result<&'static str, LoginFailure> {
        match self.session_type {
            SessionType::Normal if offers(offer, "CHAP") => {
                self.chap_chosen = true;
                Ok("CHAP")
            }
            SessionType::Discovery if offers(offer, "None") => Ok("None"),
            _ => Err(LoginFailure::AuthenticationFailed),
        }
    }

    /// `AuthMethod=CHAP` was agreed, so `CHAP_*` keys may follow.
    pub fn chap_chosen(&self) -> bool {
        self.chap_chosen
    }

    /// Whether a request in stage `current` may get the transit it asks for. A normal session may not leave
    /// the security stage before CHAP succeeds: a transit asked for there is held (answered with T=0, as
    /// RFC 7143 appendix B shows), and any later stage reached without it fails the login.
    pub fn grant_transit(
        &self,
        current: u8,
        transit: bool,
        authenticated: bool,
    ) -> Result<bool, LoginFailure> {
        match (self.session_type, current, authenticated) {
            (SessionType::Discovery, _, _) | (SessionType::Normal, _, true) => Ok(transit),
            (SessionType::Normal, STAGE_SECURITY, false) => Ok(false),
            (SessionType::Normal, _, false) => Err(LoginFailure::AuthenticationFailed),
        }
    }

    /// Checks who logs in and to what, once the first login request is answered.
    pub fn check_identity(&self, target_iqn: &str) -> Result<(), LoginFailure> {
        if self.initiator_name.is_none() {
            return Err(LoginFailure::MissingParameter);
        }
        match (self.session_type, &self.target_name) {
            (SessionType::Discovery, _) => Ok(()),
            (SessionType::Normal, None) => Err(LoginFailure::MissingParameter),
            (SessionType::Normal, Some(name)) if name == target_iqn => Ok(()),
            (SessionType::Normal, Some(_)) => Err(LoginFailure::TargetNotFound),
        }
    }

    /// Keys the target must still declare before full feature phase.
    pub fn closing_keys(&mut self) -> Pairs {
        self.declare_max_recv().into_iter().collect()
    }

    fn declare_max_recv(&mut self) -> Option<(String, String)> {
        if self.declared_max_recv {
            return None;
        }
        self.declared_max_recv = true;
        Some(pair(
            "MaxRecvDataSegmentLength",
            &TARGET_MAX_RECV_DATA_SEGMENT_LENGTH.to_string(),
        ))
    }
}

fn pair(key: &str, value: &str) -> (String, String) {
    (key.to_owned(), value.to_owned())
}

fn offers(list: &str, wanted: &str) -> bool {
    list.split(',').any(|v| v == wanted)
}

fn yes_no(yes: bool) -> String {
    if yes { "Yes" } else { "No" }.to_owned()
}

fn length(value: &str) -> Option<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|n| (MIN_LENGTH..=MAX_LENGTH).contains(n))
}

/// Result function Minimum: answers min(offer, ours) and records it.
fn negotiate_min(offer: &str, ours: u32, slot: &mut u32) -> String {
    match length(offer) {
        Some(n) => {
            *slot = n.min(ours);
            slot.to_string()
        }
        None => "Reject".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IQN: &str = "iqn.2026-12.local.rsvault:plain";

    fn keys(pairs: &[(&str, &str)]) -> Pairs {
        pairs.iter().map(|(k, v)| pair(k, v)).collect()
    }

    fn value<'a>(answers: &'a Pairs, key: &str) -> Option<&'a str> {
        answers
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Shaped like the Microsoft initiator's two login requests.
    fn windows_login(n: &mut Negotiation) -> (Pairs, Pairs) {
        let security = n
            .answer(&keys(&[
                ("InitiatorName", "iqn.1991-05.com.microsoft:pc"),
                ("SessionType", "Normal"),
                ("TargetName", IQN),
                ("AuthMethod", "None,CHAP"),
            ]))
            .unwrap();
        let operational = n
            .answer(&keys(&[
                ("HeaderDigest", "CRC32C,None"),
                ("DataDigest", "None"),
                ("MaxConnections", "1"),
                ("InitialR2T", "No"),
                ("ImmediateData", "Yes"),
                ("MaxRecvDataSegmentLength", "65536"),
                ("MaxBurstLength", "1048576"),
                ("FirstBurstLength", "262144"),
                ("DefaultTime2Wait", "0"),
                ("DefaultTime2Retain", "0"),
                ("MaxOutstandingR2T", "1"),
                ("DataPDUInOrder", "Yes"),
                ("DataSequenceInOrder", "Yes"),
                ("ErrorRecoveryLevel", "0"),
                ("X-com.microsoft.Something", "1"),
            ]))
            .unwrap();
        (security, operational)
    }

    #[test]
    fn answers_windows_style_login() {
        let mut n = Negotiation::default();
        let (security, operational) = windows_login(&mut n);
        assert_eq!(value(&security, "AuthMethod"), Some("CHAP"));
        assert!(n.chap_chosen());
        assert_eq!(value(&security, "TargetPortalGroupTag"), Some("1"));
        assert_eq!(n.check_identity(IQN), Ok(()));

        assert_eq!(value(&operational, "HeaderDigest"), Some("None"));
        assert_eq!(value(&operational, "InitialR2T"), Some("Yes"));
        assert_eq!(value(&operational, "ImmediateData"), Some("Yes"));
        assert_eq!(value(&operational, "MaxBurstLength"), Some("262144"));
        assert_eq!(value(&operational, "FirstBurstLength"), Some("65536"));
        assert_eq!(
            value(&operational, "MaxRecvDataSegmentLength"),
            Some("262144")
        );
        assert_eq!(
            value(&operational, "X-com.microsoft.Something"),
            Some("NotUnderstood")
        );
        assert_eq!(
            n.params,
            Params {
                max_send_data_segment_length: 65_536,
                max_burst_length: 262_144,
                first_burst_length: 65_536,
                immediate_data: true,
            }
        );
        assert!(
            n.closing_keys().is_empty(),
            "MaxRecvDataSegmentLength declared once"
        );
    }

    #[test]
    fn declares_max_recv_on_transition_when_never_offered() {
        let mut n = Negotiation::default();
        n.answer(&keys(&[
            ("InitiatorName", "i"),
            ("SessionType", "Discovery"),
        ]))
        .unwrap();
        assert_eq!(n.session_type, SessionType::Discovery);
        assert_eq!(n.check_identity(IQN), Ok(()));
        let closing = n.closing_keys();
        assert_eq!(value(&closing, "MaxRecvDataSegmentLength"), Some("262144"));
    }

    #[test]
    fn refuses_no_auth_for_normal_chap_for_discovery_and_digest_only() {
        let mut n = Negotiation::default();
        assert_eq!(
            n.answer(&keys(&[("AuthMethod", "None")])),
            Err(LoginFailure::AuthenticationFailed)
        );
        let mut n = Negotiation::default();
        assert_eq!(
            n.answer(&keys(&[
                ("AuthMethod", "CHAP"),
                ("SessionType", "Discovery")
            ])),
            Err(LoginFailure::AuthenticationFailed)
        );
        let mut n = Negotiation::default();
        let answers = n
            .answer(&keys(&[
                ("AuthMethod", "None"),
                ("SessionType", "Discovery"),
            ]))
            .unwrap();
        assert_eq!(value(&answers, "AuthMethod"), Some("None"));
        assert!(!n.chap_chosen());
        let mut n = Negotiation::default();
        assert_eq!(
            n.answer(&keys(&[("HeaderDigest", "CRC32C")])),
            Err(LoginFailure::Unsupported)
        );
    }

    #[test]
    fn normal_session_leaves_security_only_once_authenticated() {
        let normal = Negotiation::default();
        assert_eq!(normal.grant_transit(STAGE_SECURITY, true, false), Ok(false));
        assert_eq!(normal.grant_transit(STAGE_SECURITY, true, true), Ok(true));
        assert_eq!(
            normal.grant_transit(1, true, false),
            Err(LoginFailure::AuthenticationFailed)
        );
        assert_eq!(
            normal.grant_transit(1, false, false),
            Err(LoginFailure::AuthenticationFailed)
        );
        assert_eq!(normal.grant_transit(1, true, true), Ok(true));

        let mut discovery = Negotiation::default();
        discovery
            .answer(&keys(&[("SessionType", "Discovery")]))
            .unwrap();
        assert_eq!(
            discovery.grant_transit(STAGE_SECURITY, true, false),
            Ok(true)
        );
        assert_eq!(discovery.grant_transit(1, true, false), Ok(true));
    }

    #[test]
    fn rejects_out_of_range_lengths() {
        let mut n = Negotiation::default();
        let answers = n
            .answer(&keys(&[
                ("MaxBurstLength", "100"),
                ("MaxRecvDataSegmentLength", "x"),
            ]))
            .unwrap();
        assert_eq!(value(&answers, "MaxBurstLength"), Some("Reject"));
        assert_eq!(n.params, Params::default());
    }

    #[test]
    fn checks_initiator_and_target_identity() {
        let mut n = Negotiation::default();
        n.answer(&keys(&[("TargetName", IQN)])).unwrap();
        assert_eq!(n.check_identity(IQN), Err(LoginFailure::MissingParameter));

        let mut n = Negotiation::default();
        n.answer(&keys(&[("InitiatorName", "i")])).unwrap();
        assert_eq!(n.check_identity(IQN), Err(LoginFailure::MissingParameter));

        let mut n = Negotiation::default();
        n.answer(&keys(&[
            ("InitiatorName", "i"),
            ("TargetName", "iqn.other"),
        ]))
        .unwrap();
        assert_eq!(n.check_identity(IQN), Err(LoginFailure::TargetNotFound));
    }
}
