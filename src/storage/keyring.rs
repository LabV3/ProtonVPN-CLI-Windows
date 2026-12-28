use crate::error::{ProtonCliError, Result};
use crate::storage::state::AppPaths;
use serde::{Deserialize, Serialize};
use std::fs;

const KEYRING_SERVICE: &str = "ProtonCLI";
const KEYRING_USER: &str = "proton_vpn_session";

/// Compact secrets kept inside Windows Credential Manager (stays well under 2560-byte limit).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSecrets {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub scopes: Vec<String>,
    pub account_name: String,
    pub ed25519_private_key_b64: String,
}

/// Non-secret VPN account metadata stored in local cache JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAccountMeta {
    pub max_tier: i32,
    pub plan_name: String,
    pub plan_title: String,
    pub max_connect: i32,
    pub vpn_username: String,
    pub vpn_password: String,
    pub certificate_pem: String,
    pub certificate_expiration: i64,
    pub certificate_refresh_time: i64,
    pub location_ip: String,
    pub location_country: String,
    pub location_lat: Option<f64>,
    pub location_long: Option<f64>,
    pub location_isp: Option<String>,
    pub location_expiration: i64,
}

#[derive(Debug, Clone)]
pub struct FullSession {
    pub secrets: StoredSecrets,
    pub meta: Option<StoredAccountMeta>,
}

impl FullSession {
    pub fn is_logged_in_with_data(&self) -> bool {
        !self.secrets.uid.is_empty()
            && !self.secrets.scopes.iter().any(|s| s == "twofactor")
            && self.meta.is_some()
    }

    pub fn user_tier(&self) -> i32 {
        self.meta.as_ref().map(|m| m.max_tier).unwrap_or(0)
    }

    pub fn is_certificate_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        match &self.meta {
            Some(m) => m.certificate_pem.is_empty() || now >= m.certificate_refresh_time,
            None => true,
        }
    }
}

pub struct SessionStore {
    paths: AppPaths,
}

impl SessionStore {
    pub fn new(paths: AppPaths) -> Self {
        Self { paths }
    }

    pub fn load(&self) -> Result<Option<FullSession>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
            .map_err(|e| ProtonCliError::Storage(format!("Keyring init failed: {e}")))?;

        let secrets_json = match entry.get_password() {
            Ok(val) => val,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(e) => {
                log::warn!("Windows Credential Manager read failed ({e}), checking fallback");
                let fallback = self.paths.secrets_fallback_file();
                if fallback.exists() {
                    fs::read_to_string(&fallback).map_err(|io| {
                        ProtonCliError::Storage(format!("Failed to read fallback session: {io}"))
                    })?
                } else {
                    return Ok(None);
                }
            }
        };

        let secrets: StoredSecrets = serde_json::from_str(&secrets_json)
            .map_err(|e| ProtonCliError::Storage(format!("Corrupt session secrets: {e}")))?;

        let meta_path = self.paths.session_meta_file();
        let meta = if meta_path.exists() {
            let content = fs::read_to_string(&meta_path).ok();
            content.and_then(|c| serde_json::from_str::<StoredAccountMeta>(&c).ok())
        } else {
            None
        };

        Ok(Some(FullSession { secrets, meta }))
    }

    pub fn save(&self, session: &FullSession) -> Result<()> {
        self.paths.ensure_dirs()?;

        let secrets_json = serde_json::to_string(&session.secrets)
            .map_err(|e| ProtonCliError::Storage(format!("Serialize secrets failed: {e}")))?;

        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
            .map_err(|e| ProtonCliError::Storage(format!("Keyring init failed: {e}")))?;

        if let Err(e) = entry.set_password(&secrets_json) {
            log::warn!("Windows Credential Manager write failed ({e}), writing local fallback");
            fs::write(self.paths.secrets_fallback_file(), &secrets_json)
                .map_err(|io| ProtonCliError::Storage(format!("Failed writing session: {io}")))?;
        } else {
            let _ = fs::remove_file(self.paths.secrets_fallback_file());
        }

        let meta_path = self.paths.session_meta_file();
        if let Some(meta) = &session.meta {
            let meta_json = serde_json::to_string_pretty(meta)
                .map_err(|e| ProtonCliError::Storage(format!("Serialize meta failed: {e}")))?;
            fs::write(&meta_path, meta_json)
                .map_err(|io| ProtonCliError::Storage(format!("Failed writing meta: {io}")))?;
        } else {
            let _ = fs::remove_file(&meta_path);
        }

        Ok(())
    }

    pub fn clear(&self) -> Result<()> {
        if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
            let _ = entry.delete_credential();
        }
        let _ = fs::remove_file(self.paths.secrets_fallback_file());
        let _ = fs::remove_file(self.paths.session_meta_file());
        let _ = fs::remove_file(self.paths.serverlist_file());
        let _ = fs::remove_file(self.paths.clientconfig_file());
        Ok(())
    }
}
