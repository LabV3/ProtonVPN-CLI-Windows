use crate::constants::{
    CLIENT_CONFIG_REFRESH_INTERVAL_SECS, LOADS_REFRESH_INTERVAL_SECS,
    LOGICALS_REFRESH_INTERVAL_SECS, UNIX_EPOCH_HTTP,
};
use crate::country_codes::get_country_name_by_code;
use crate::error::{ProtonCliError, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

pub const FEATURE_SECURE_CORE: u32 = 1 << 0;
pub const FEATURE_TOR: u32 = 1 << 1;
pub const FEATURE_P2P: u32 = 1 << 2;
#[allow(dead_code)]
pub const FEATURE_STREAMING: u32 = 1 << 3;
#[allow(dead_code)]
pub const FEATURE_IPV6: u32 = 1 << 4;

pub const HUMAN_VERIFICATION_REQUIRED_CODE: i64 = 9001;
pub const INVALID_HUMAN_VERIFICATION_TOKEN_CODE: i64 = 12087;

#[derive(Debug, Clone)]
pub struct BrowserHumanVerification {
    pub url: String,
    pub token: String,
    pub token_type: String,
}

impl BrowserHumanVerification {
    pub fn from_api_error(
        http_code: u16,
        body_code: i64,
        details: &Option<serde_json::Value>,
    ) -> Option<Self> {
        let is_hv = (http_code == 422 && body_code == HUMAN_VERIFICATION_REQUIRED_CODE)
            || body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE;
        if !is_hv || body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE {
            return None;
        }
        let details = details.as_ref()?.as_object()?;
        let web_url = details.get("WebUrl")?.as_str()?;
        let token = details.get("HumanVerificationToken")?.as_str()?;
        let parsed = Url::parse(web_url).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }

        let methods_raw: Vec<String> = parsed
            .query_pairs()
            .filter(|(k, _)| k == "methods")
            .map(|(_, v)| v.to_string())
            .collect();
        let methods: Vec<&str> = methods_raw
            .iter()
            .flat_map(|m| m.split(','))
            .collect();

        if methods.contains(&"captcha") {
            return Some(Self {
                url: web_url.to_string(),
                token: token.to_string(),
                token_type: "captcha".to_string(),
            });
        }

        let recovery: Vec<&str> = ["ownership-email", "ownership-sms"]
            .into_iter()
            .filter(|m| methods.contains(m))
            .collect();
        if recovery.is_empty() {
            return None;
        }
        Some(Self {
            url: web_url.to_string(),
            token: token.to_string(),
            token_type: recovery.join(","),
        })
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LoginOutcome {
    pub authenticated: bool,
    pub twofa_required: bool,
    pub fido2_supported: bool,
    pub human_verification_required: bool,
    pub human_verification: Option<BrowserHumanVerification>,
}

// --- Auth API responses ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthInfoResponse {
    pub modulus: String,
    pub server_ephemeral: String,
    pub version: u32,
    pub salt: String,
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthResponse {
    #[serde(rename = "UID")]
    pub uid: String,
    #[serde(rename = "AccessToken")]
    pub access_token: String,
    #[serde(rename = "RefreshToken")]
    pub refresh_token: String,
    #[serde(rename = "ServerProof")]
    pub server_proof: Option<String>,
    #[serde(rename = "Scopes", default)]
    pub scopes: Vec<String>,
    #[serde(rename = "2FA")]
    pub two_fa: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
pub struct TwoFaResponse {
    #[serde(rename = "Code")]
    pub code: i64,
    #[serde(rename = "Scopes", default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RefreshResponse {
    #[serde(rename = "AccessToken")]
    pub access_token: String,
    #[serde(rename = "RefreshToken")]
    pub refresh_token: String,
    #[serde(rename = "Scopes", default)]
    pub scopes: Vec<String>,
}

// --- VPN API responses ---

#[derive(Debug, Clone, Deserialize)]
pub struct VpnInfoResponse {
    #[serde(rename = "VPN")]
    pub vpn: VpnInfo,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VpnInfo {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Password", default)]
    pub password: String,
    #[serde(rename = "PlanName", default)]
    pub plan_name: String,
    #[serde(rename = "PlanTitle", default)]
    pub plan_title: String,
    #[serde(rename = "MaxTier", default)]
    pub max_tier: i32,
    #[serde(rename = "MaxConnect", default)]
    pub max_connect: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CertificateResponse {
    #[serde(rename = "Certificate")]
    pub certificate: String,
    #[serde(rename = "ExpirationTime")]
    pub expiration_time: i64,
    #[serde(rename = "RefreshTime")]
    pub refresh_time: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocationResponse {
    #[serde(rename = "IP")]
    pub ip: String,
    #[serde(rename = "Lat")]
    pub lat: Option<f64>,
    #[serde(rename = "Long")]
    pub long: Option<f64>,
    #[serde(rename = "Country", default)]
    pub country: String,
    #[serde(rename = "ISP")]
    pub isp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolPorts {
    #[serde(rename = "UDP", default)]
    pub udp: Vec<u16>,
    #[serde(rename = "TCP", default)]
    pub tcp: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefaultPorts {
    #[serde(rename = "OpenVPN")]
    pub openvpn: ProtocolPorts,
    #[serde(rename = "WireGuard")]
    pub wireguard: ProtocolPorts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfigCache {
    #[serde(rename = "DefaultPorts")]
    pub default_ports: DefaultPorts,
    #[serde(rename = "ExpirationTime", default)]
    pub expiration_time: i64,
}

impl Default for ClientConfigCache {
    fn default() -> Self {
        Self {
            default_ports: DefaultPorts {
                openvpn: ProtocolPorts {
                    udp: vec![80, 51820, 4569, 1194, 5060],
                    tcp: vec![443, 7770, 8443],
                },
                wireguard: ProtocolPorts {
                    udp: vec![443, 88, 1224, 51820, 500, 4500],
                    tcp: vec![443],
                },
            },
            expiration_time: 0,
        }
    }
}

impl ClientConfigCache {
    pub fn is_expired(&self) -> bool {
        chrono::Utc::now().timestamp() > self.expiration_time
    }

    pub fn next_expiration() -> i64 {
        let jitter: f64 = 1.0 + 0.22 * (2.0 * rand::thread_rng().gen::<f64>() - 1.0);
        chrono::Utc::now().timestamp()
            + (CLIENT_CONFIG_REFRESH_INTERVAL_SECS as f64 * jitter) as i64
    }
}

// --- Server List & Logicals ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhysicalServer {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "EntryIP", default)]
    pub entry_ip: String,
    #[serde(rename = "ExitIP", default)]
    pub exit_ip: String,
    #[serde(rename = "Domain", default)]
    pub domain: String,
    #[serde(rename = "Status", default)]
    pub status: i32,
    #[serde(rename = "Label", default)]
    pub label: String,
    #[serde(rename = "X25519PublicKey", default)]
    pub x25519_public_key: Option<String>,
}

impl PhysicalServer {
    pub fn is_enabled(&self) -> bool {
        self.status == 1
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalServer {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "EntryCountry", default)]
    pub entry_country: String,
    #[serde(rename = "ExitCountry", default)]
    pub exit_country: String,
    #[serde(rename = "HostCountry")]
    pub host_country: Option<String>,
    #[serde(rename = "City")]
    pub city: Option<String>,
    #[serde(rename = "State")]
    pub state: Option<String>,
    #[serde(rename = "Features", default)]
    pub features: u32,
    #[serde(rename = "Tier", default)]
    pub tier: i32,
    #[serde(rename = "Load", default)]
    pub load: i32,
    #[serde(rename = "Score", default)]
    pub score: f64,
    #[serde(rename = "Status", default)]
    pub status: i32,
    #[serde(rename = "Servers", default)]
    pub servers: Vec<PhysicalServer>,
}

impl LogicalServer {
    pub fn is_enabled(&self) -> bool {
        self.status == 1 && self.servers.iter().any(|p| p.is_enabled())
    }

    pub fn has_feature(&self, flag: u32) -> bool {
        (self.features & flag) != 0
    }

    pub fn entry_country_name(&self) -> String {
        get_country_name_by_code(&self.entry_country)
    }

    pub fn exit_country_name(&self) -> String {
        get_country_name_by_code(&self.exit_country)
    }

    /// Exact match of `_get_most_specific_server_location` in `proton-vpn-cli/commands/server.py`.
    pub fn most_specific_location(&self) -> String {
        let entry_name = self.entry_country_name();
        if self.has_feature(FEATURE_SECURE_CORE) {
            if let Some(city) = &self.city {
                if !city.is_empty() {
                    return format!("{city}, via {entry_name}");
                }
            }
        }
        if let Some(city) = &self.city {
            if !city.is_empty() {
                return format!("{city}, {entry_name}");
            }
        }
        entry_name
    }

    pub fn random_enabled_physical(&self) -> Result<&PhysicalServer> {
        let enabled: Vec<&PhysicalServer> = self.servers.iter().filter(|s| s.is_enabled()).collect();
        if enabled.is_empty() {
            return Err(ProtonCliError::ServerNotFound(
                "No physical servers could be found".into(),
            ));
        }
        let idx = rand::thread_rng().gen_range(0..enabled.len());
        Ok(enabled[idx])
    }

    /// Selects an enabled physical server excluding `excluded_exit_ip` if another node exists.
    /// Returns `(physical, used_different_ip)`.
    pub fn physical_excluding_exit_ip(&self, excluded_exit_ip: &str) -> Result<(&PhysicalServer, bool)> {
        let enabled: Vec<&PhysicalServer> = self.servers.iter().filter(|s| s.is_enabled()).collect();
        if enabled.is_empty() {
            return Err(ProtonCliError::ServerNotFound(
                "No physical servers could be found".into(),
            ));
        }
        let different: Vec<&PhysicalServer> = enabled
            .iter()
            .copied()
            .filter(|s| s.exit_ip != excluded_exit_ip)
            .collect();
        if !different.is_empty() {
            let idx = rand::thread_rng().gen_range(0..different.len());
            Ok((different[idx], true))
        } else {
            let idx = rand::thread_rng().gen_range(0..enabled.len());
            Ok((enabled[idx], false))
        }
    }

    /// Selects the enabled physical server matching `target_exit_ip` exactly.
    pub fn physical_by_exit_ip(&self, target_exit_ip: &str) -> Option<&PhysicalServer> {
        self.servers
            .iter()
            .find(|s| s.is_enabled() && s.exit_ip == target_exit_ip)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerLoadItem {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Load")]
    pub load: i32,
    #[serde(rename = "Score")]
    pub score: f64,
    #[serde(rename = "Status")]
    pub status: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerListCache {
    #[serde(rename = "LogicalServers")]
    pub logicals: Vec<LogicalServer>,
    #[serde(rename = "ExpirationTime")]
    pub expiration_time: i64,
    #[serde(rename = "LoadsExpirationTime")]
    pub loads_expiration_time: i64,
    #[serde(rename = "LastModifiedTime")]
    pub last_modified_time: String,
    #[serde(rename = "MaxTier")]
    pub user_tier: i32,
}

#[derive(Debug, Clone)]
pub struct CitySummary {
    pub name: String,
    pub features: u32,
}

#[derive(Debug, Clone)]
pub struct CountrySummary {
    pub code: String,
    pub name: String,
    pub cities: Vec<CitySummary>,
}

impl ServerListCache {
    pub fn new(logicals: Vec<LogicalServer>, user_tier: i32, last_modified: Option<String>) -> Self {
        Self {
            logicals,
            expiration_time: Self::next_logicals_expiration(),
            loads_expiration_time: Self::next_loads_expiration(),
            last_modified_time: last_modified.unwrap_or_else(|| UNIX_EPOCH_HTTP.to_string()),
            user_tier,
        }
    }

    pub fn next_logicals_expiration() -> i64 {
        let jitter: f64 = 1.0 + 0.22 * (2.0 * rand::thread_rng().gen::<f64>() - 1.0);
        chrono::Utc::now().timestamp()
            + (LOGICALS_REFRESH_INTERVAL_SECS as f64 * jitter) as i64
    }

    pub fn next_loads_expiration() -> i64 {
        let jitter: f64 = 1.0 + 0.22 * (2.0 * rand::thread_rng().gen::<f64>() - 1.0);
        chrono::Utc::now().timestamp()
            + (LOADS_REFRESH_INTERVAL_SECS as f64 * jitter) as i64
    }

    pub fn is_expired(&self) -> bool {
        chrono::Utc::now().timestamp() > self.expiration_time
    }

    pub fn is_loads_expired(&self) -> bool {
        chrono::Utc::now().timestamp() > self.loads_expiration_time
    }

    pub fn update_loads(&mut self, loads: Vec<ServerLoadItem>) {
        let map: std::collections::HashMap<String, ServerLoadItem> =
            loads.into_iter().map(|l| (l.id.clone(), l)).collect();
        for server in &mut self.logicals {
            if let Some(upd) = map.get(&server.id) {
                server.load = upd.load;
                server.score = upd.score;
                server.status = upd.status;
            }
        }
        self.loads_expiration_time = Self::next_loads_expiration();
    }

    pub fn get_by_name(&self, name: &str) -> Result<&LogicalServer> {
        let upper = name.to_uppercase();
        self.logicals
            .iter()
            .find(|s| s.name.to_uppercase() == upper)
            .ok_or_else(|| ProtonCliError::ServerNotFound(name.to_string()))
    }

    pub fn get_by_exit_ip(&self, exit_ip: &str) -> Option<&LogicalServer> {
        self.logicals
            .iter()
            .find(|s| s.servers.iter().any(|p| p.exit_ip == exit_ip))
    }

    /// Groups servers by exit country (sorted alphabetically by country name), and by city inside each country,
    /// excluding Secure Core servers from city lists (1:1 with `Country._build_locations`).
    pub fn group_by_country(&self) -> Vec<CountrySummary> {
        // Key: (country_name, country_code_lower) -> BTreeMap<city_name, aggregated_features>
        let mut by_country: BTreeMap<(String, String), BTreeMap<String, u32>> = BTreeMap::new();

        for s in &self.logicals {
            let code_lower = s.exit_country.to_lowercase();
            let country_name = s.exit_country_name();
            let city_map = by_country.entry((country_name, code_lower)).or_default();

            if !s.has_feature(FEATURE_SECURE_CORE) {
                if let Some(city) = &s.city {
                    if !city.is_empty() {
                        *city_map.entry(city.clone()).or_insert(0) |= s.features;
                    }
                }
            }
        }

        by_country
            .into_iter()
            .map(|((name, code), city_map)| {
                let cities = city_map
                    .into_iter()
                    .map(|(city_name, features)| CitySummary {
                        name: city_name,
                        features,
                    })
                    .collect();
                CountrySummary { code, name, cities }
            })
            .collect()
    }
}

pub fn format_displayable_features(features_mask: u32) -> String {
    let mut names: BTreeSet<&str> = BTreeSet::new();
    if (features_mask & FEATURE_P2P) != 0 {
        names.insert("P2P");
    }
    if (features_mask & FEATURE_SECURE_CORE) != 0 {
        names.insert("Secure Core");
    }
    if (features_mask & FEATURE_TOR) != 0 {
        names.insert("Tor");
    }
    names.into_iter().collect::<Vec<_>>().join(", ")
}
