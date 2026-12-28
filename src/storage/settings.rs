use crate::error::{ProtonCliError, Result};
use crate::storage::state::AppPaths;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NetShield {
    NoBlock = 0,
    BlockMaliciousUrl = 1,
    BlockAdsAndTracking = 2,
}

impl NetShield {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::BlockMaliciousUrl,
            2 => Self::BlockAdsAndTracking,
            _ => Self::NoBlock,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    #[allow(dead_code)]
    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "off" => Some(Self::NoBlock),
            "malware-only" => Some(Self::BlockMaliciousUrl),
            "malware-ads-trackers" => Some(Self::BlockAdsAndTracking),
            _ => None,
        }
    }

    pub fn to_cli_str(self) -> &'static str {
        match self {
            Self::NoBlock => "off",
            Self::BlockMaliciousUrl => "malware-only",
            Self::BlockAdsAndTracking => "malware-ads-trackers",
        }
    }

    pub fn to_human_str(self) -> &'static str {
        match self {
            Self::NoBlock => "disabled",
            Self::BlockMaliciousUrl => "malware only",
            Self::BlockAdsAndTracking => "malware, ads and trackers",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KillSwitchState {
    Off = 0,
    On = 1,
}

impl KillSwitchState {
    pub fn from_u8(v: u8) -> Self {
        if v == 0 {
            Self::Off
        } else {
            Self::On
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    #[allow(dead_code)]
    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "off" => Some(Self::Off),
            "standard" => Some(Self::On),
            _ => None,
        }
    }

    pub fn to_cli_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "standard",
        }
    }

    pub fn to_human_str(self) -> &'static str {
        match self {
            Self::Off => "disabled",
            Self::On => "standard",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomDnsEntry {
    pub ip: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomDns {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ip_list: Vec<CustomDnsEntry>,
}

impl CustomDns {
    pub fn to_cli_display(&self) -> String {
        let enabled_str = if self.enabled { "on" } else { "off" };
        if self.ip_list.is_empty() {
            return enabled_str.to_string();
        }
        let max_len = 2;
        let mut shown: Vec<String> = self
            .ip_list
            .iter()
            .take(max_len)
            .map(|e| e.ip.clone())
            .collect();
        if self.ip_list.len() > max_len {
            shown.push("...".to_string());
        }
        format!("{enabled_str}  [{}]", shown.join(", "))
    }

    pub fn enabled_ipv4s(&self) -> Vec<String> {
        if !self.enabled {
            return vec![];
        }
        self.ip_list
            .iter()
            .filter(|e| e.enabled && e.ip.parse::<std::net::Ipv4Addr>().is_ok())
            .map(|e| e.ip.clone())
            .collect()
    }

    pub fn enabled_ipv6s(&self) -> Vec<String> {
        if !self.enabled {
            return vec![];
        }
        self.ip_list
            .iter()
            .filter(|e| e.enabled && e.ip.parse::<std::net::Ipv6Addr>().is_ok())
            .map(|e| e.ip.clone())
            .collect()
    }
}

pub fn parse_dns_ips(list: &[String]) -> Result<Vec<CustomDnsEntry>> {
    let mut parsed = Vec::with_capacity(list.len());
    for raw in list {
        let ip: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| ProtonCliError::InvalidDns(raw.clone()))?;
        parsed.push(CustomDnsEntry {
            ip: ip.to_string(),
            enabled: true,
        });
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawFeaturesSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netshield: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moderate_nat: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_accelerator: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub killswitch: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anonymous_crash_reports: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features: Option<RawFeaturesSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_dns: Option<CustomDns>,
}

/// Resolved settings with tier-appropriate defaults (matching proton/vpn/core/settings/settings.py).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Settings {
    pub protocol: String,
    pub killswitch: KillSwitchState,
    pub ipv6: bool,
    pub anonymous_crash_reports: bool,
    pub netshield: NetShield,
    pub moderate_nat: bool,
    pub vpn_accelerator: bool,
    pub port_forwarding: bool,
    pub custom_dns: CustomDns,
    raw: RawSettings,
}

impl Settings {
    pub fn from_raw(raw: RawSettings, user_tier: i32) -> Self {
        let default_netshield = if user_tier < 1 {
            NetShield::NoBlock
        } else {
            NetShield::BlockMaliciousUrl
        };
        let feats = raw.features.clone().unwrap_or_default();

        Self {
            protocol: raw
                .protocol
                .clone()
                .unwrap_or_else(|| "wireguard".to_string()),
            killswitch: KillSwitchState::from_u8(raw.killswitch.unwrap_or(0)),
            ipv6: raw.ipv6.unwrap_or(true),
            anonymous_crash_reports: raw.anonymous_crash_reports.unwrap_or(true),
            netshield: feats
                .netshield
                .map(NetShield::from_u8)
                .unwrap_or(default_netshield),
            moderate_nat: feats.moderate_nat.unwrap_or(false),
            vpn_accelerator: feats.vpn_accelerator.unwrap_or(true),
            port_forwarding: feats.port_forwarding.unwrap_or(false),
            custom_dns: raw.custom_dns.clone().unwrap_or_default(),
            raw,
        }
    }

    pub fn set_netshield(&mut self, v: NetShield) {
        self.netshield = v;
        self.raw.features.get_or_insert_with(Default::default).netshield = Some(v.to_u8());
    }

    pub fn set_killswitch(&mut self, v: KillSwitchState) {
        self.killswitch = v;
        self.raw.killswitch = Some(v.to_u8());
    }

    pub fn set_port_forwarding(&mut self, v: bool) {
        self.port_forwarding = v;
        self.raw
            .features
            .get_or_insert_with(Default::default)
            .port_forwarding = Some(v);
    }

    pub fn set_custom_dns(&mut self, v: CustomDns) {
        self.custom_dns = v.clone();
        self.raw.custom_dns = Some(v);
    }

    pub fn set_vpn_accelerator(&mut self, v: bool) {
        self.vpn_accelerator = v;
        self.raw
            .features
            .get_or_insert_with(Default::default)
            .vpn_accelerator = Some(v);
    }

    pub fn set_moderate_nat(&mut self, v: bool) {
        self.moderate_nat = v;
        self.raw
            .features
            .get_or_insert_with(Default::default)
            .moderate_nat = Some(v);
    }

    pub fn set_ipv6(&mut self, v: bool) {
        self.ipv6 = v;
        self.raw.ipv6 = Some(v);
    }

    pub fn set_anonymous_crash_reports(&mut self, v: bool) {
        self.anonymous_crash_reports = v;
        self.raw.anonymous_crash_reports = Some(v);
    }

    pub fn to_raw(&self) -> &RawSettings {
        &self.raw
    }
}

pub struct SettingsStore {
    paths: AppPaths,
}

impl SettingsStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    pub fn load(&self, user_tier: i32) -> Result<Settings> {
        let path = self.paths.settings_file();
        let raw = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| ProtonCliError::Storage(format!("Failed to read settings: {e}")))?;
            serde_json::from_str::<RawSettings>(&content).unwrap_or_default()
        } else {
            RawSettings::default()
        };
        Ok(Settings::from_raw(raw, user_tier))
    }

    pub fn save(&self, settings: &Settings) -> Result<()> {
        self.paths.ensure_dirs()?;
        let content = serde_json::to_string_pretty(settings.to_raw())
            .map_err(|e| ProtonCliError::Storage(format!("Serialize settings failed: {e}")))?;
        fs::write(self.paths.settings_file(), content)
            .map_err(|e| ProtonCliError::Storage(format!("Write settings failed: {e}")))?;
        Ok(())
    }

    pub fn delete(&self) {
        let _ = fs::remove_file(self.paths.settings_file());
    }
}
