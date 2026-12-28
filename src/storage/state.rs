use crate::error::{ProtonCliError, Result};
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self> {
        let base = BaseDirs::new()
            .ok_or_else(|| ProtonCliError::Storage("Could not determine user directories".into()))?;
        let root = base.data_local_dir().join("Proton").join("VPN-CLI");
        Ok(Self {
            config_dir: root.join("config"),
            cache_dir: root.join("cache"),
            logs_dir: root.join("logs"),
        })
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [&self.config_dir, &self.cache_dir, &self.logs_dir] {
            fs::create_dir_all(dir)
                .map_err(|e| ProtonCliError::Storage(format!("Create dir {}: {e}", dir.display())))?;
        }
        Ok(())
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    pub fn session_meta_file(&self) -> PathBuf {
        self.cache_dir.join("session_meta.json")
    }

    pub fn secrets_fallback_file(&self) -> PathBuf {
        self.cache_dir.join("session_secrets.json")
    }

    pub fn serverlist_file(&self) -> PathBuf {
        self.cache_dir.join("serverlist.json")
    }

    pub fn clientconfig_file(&self) -> PathBuf {
        self.cache_dir.join("clientconfig.json")
    }

    pub fn connection_state_file(&self) -> PathBuf {
        self.cache_dir.join("connection_state.json")
    }

    pub fn last_server_file(&self) -> PathBuf {
        self.cache_dir.join("last_server.json")
    }

    /// Directory for WireGuard .conf file accessible by SYSTEM service (`%ProgramData%\ProtonCLI`).
    pub fn tunnel_config_dir(&self) -> PathBuf {
        if let Ok(pd) = std::env::var("ProgramData") {
            PathBuf::from(pd).join("ProtonCLI")
        } else {
            self.cache_dir.join("tunnels")
        }
    }

    pub fn tunnel_config_file(&self) -> PathBuf {
        self.tunnel_config_dir()
            .join(format!("{}.conf", crate::constants::TUNNEL_NAME))
    }
}

/// Persisted state of the currently active VPN connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnectionState {
    pub server_name: String,
    pub server_id: String,
    pub domain: String,
    pub entry_ip: String,
    pub exit_ip: String,
    pub label: String,
    pub protocol: String,
    pub connected_at: i64,
    pub server_ipv4: Option<String>,
    pub location_display: String,
    pub killswitch_active: bool,
}

impl ActiveConnectionState {
    pub fn load(paths: &AppPaths) -> Option<Self> {
        let content = fs::read_to_string(paths.connection_state_file()).ok()?;
        serde_json::from_str(&content).ok()
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| ProtonCliError::Storage(format!("Serialize connection state: {e}")))?;
        fs::write(paths.connection_state_file(), content)
            .map_err(|e| ProtonCliError::Storage(format!("Write connection state: {e}")))?;
        Ok(())
    }

    pub fn clear(paths: &AppPaths) {
        let _ = fs::remove_file(paths.connection_state_file());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastServerRecord {
    pub server_name: String,
    #[serde(default)]
    pub exit_country: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub exit_ip: Option<String>,
    #[serde(default)]
    pub server_ipv4: Option<String>,
}

impl LastServerRecord {
    pub fn load(paths: &AppPaths) -> Option<Self> {
        let content = fs::read_to_string(paths.last_server_file()).ok()?;
        serde_json::from_str::<Self>(&content).ok()
    }

    pub fn save(paths: &AppPaths, record: &Self) {
        let _ = paths.ensure_dirs();
        if let Ok(json) = serde_json::to_string_pretty(record) {
            let _ = fs::write(paths.last_server_file(), json);
        }
    }

    pub fn clear(paths: &AppPaths) {
        let _ = fs::remove_file(paths.last_server_file());
    }
}
