use serde::{Deserialize, Serialize};

pub const REASON_CODE_CERTIFICATE_EXPIRED: i32 = 86101;
pub const REASON_CODE_CERTIFICATE_REVOKED: i32 = 86102;
pub const REASON_CODE_MAX_SESSIONS_UNKNOWN: i32 = 86110;
pub const REASON_CODE_MAX_SESSIONS_FREE: i32 = 86111;
pub const REASON_CODE_MAX_SESSIONS_BASIC: i32 = 86112;
pub const REASON_CODE_MAX_SESSIONS_PLUS: i32 = 86113;
pub const REASON_CODE_MAX_SESSIONS_VISIONARY: i32 = 86114;
pub const REASON_CODE_MAX_SESSIONS_PRO: i32 = 86115;
pub const REASON_CODE_2FA_UNSPECIFIED: i32 = 86120;
pub const REASON_CODE_2FA_EXPIRED: i32 = 86121;
pub const REASON_CODE_2FA_SITUATION_CHANGED: i32 = 86122;

pub fn is_2fa_reason(code: i32) -> bool {
    matches!(
        code,
        REASON_CODE_2FA_UNSPECIFIED
            | REASON_CODE_2FA_EXPIRED
            | REASON_CODE_2FA_SITUATION_CHANGED
    )
}

pub fn is_max_sessions_reason(code: i32) -> bool {
    matches!(
        code,
        REASON_CODE_MAX_SESSIONS_UNKNOWN
            | REASON_CODE_MAX_SESSIONS_FREE
            | REASON_CODE_MAX_SESSIONS_BASIC
            | REASON_CODE_MAX_SESSIONS_PLUS
            | REASON_CODE_MAX_SESSIONS_VISIONARY
            | REASON_CODE_MAX_SESSIONS_PRO
    )
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct AgentFeatures {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netshield_level: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub randomized_nat: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_tcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jail: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bouncing: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AgentState {
    Connected,
    HardJailed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct Reason {
    pub code: i32,
    #[serde(rename = "final", default)]
    pub is_final: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct ConnectionDetails {
    pub device_ip: Option<String>,
    pub device_country: Option<String>,
    pub server_ipv4: Option<String>,
    pub server_ipv6: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct StatusMessage {
    pub state: AgentState,
    pub reason: Option<Reason>,
    pub features: Option<AgentFeatures>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_details: Option<ConnectionDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ErrorMessage {
    pub code: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Response {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StatusGet {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features_statistics: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Request {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features_set: Option<AgentFeatures>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_get: Option<StatusGet>,
}

impl Request {
    pub fn new_features_set(features: AgentFeatures) -> Self {
        Self {
            features_set: Some(features),
            status_get: None,
        }
    }

    pub fn new_status_get() -> Self {
        Self {
            features_set: None,
            status_get: Some(StatusGet {
                features_statistics: None,
            }),
        }
    }
}
