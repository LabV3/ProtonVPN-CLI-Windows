use crate::api::client::ProtonApiClient;
use crate::api::models::*;
use crate::country_codes::{get_country_code_for_name, validate_country_code};
use crate::crypto::keys::VpnKeyPair;
use crate::error::{ProtonCliError, Result};
use crate::local_agent::{build_agent_features, negotiate_local_agent};
use crate::storage::keyring::{FullSession, SessionStore};
use crate::storage::settings::{KillSwitchState, Settings, SettingsStore};
use crate::storage::state::{ActiveConnectionState, AppPaths, LastServerRecord};
use crate::tunnel::killswitch::{disable_killswitch, enable_standard_killswitch};
use crate::tunnel::wireguard_service::{
    is_tunnel_service_running, start_tunnel_service, stop_tunnel_service,
};
use crate::tunnel::{build_wireguard_params, render_wireguard_config, write_wireguard_config};
use rand::seq::SliceRandom;
use std::fs;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicalSelection {
    Random,
    ExcludeExitIp(String),
    ExactExitIp(String),
}

pub struct Controller {
    pub paths: AppPaths,
    pub api: ProtonApiClient,
    pub session_store: SessionStore,
    pub settings_store: SettingsStore,
    pub session: Option<FullSession>,
    pub cached_server_list: Option<ServerListCache>,
    pub cached_client_config: Option<ClientConfigCache>,
}

impl Controller {
    pub fn create() -> Result<Self> {
        let paths = AppPaths::resolve()?;
        paths.ensure_dirs()?;
        let api = ProtonApiClient::new()?;
        let session_store = SessionStore::new(paths.clone());
        let settings_store = SettingsStore::new(paths.clone());
        let session = session_store.load()?;

        let cached_server_list = fs::read_to_string(paths.serverlist_file())
            .ok()
            .and_then(|s| serde_json::from_str::<ServerListCache>(&s).ok());

        let cached_client_config = fs::read_to_string(paths.clientconfig_file())
            .ok()
            .and_then(|s| serde_json::from_str::<ClientConfigCache>(&s).ok());

        Ok(Self {
            paths,
            api,
            session_store,
            settings_store,
            session,
            cached_server_list,
            cached_client_config,
        })
    }

    pub fn is_logged_in(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| !s.secrets.uid.is_empty())
            .unwrap_or(false)
    }

    pub fn ensure_logged_in(&self) -> Result<()> {
        match &self.session {
            Some(s) if s.is_logged_in_with_data() => Ok(()),
            _ => Err(ProtonCliError::AuthenticationRequired),
        }
    }

    pub fn user_tier(&self) -> i32 {
        self.session.as_ref().map(|s| s.user_tier()).unwrap_or(0)
    }

    pub fn user_on_free_tier(&self) -> bool {
        self.user_tier() == 0
    }

    pub fn account_name(&self) -> Option<&str> {
        self.session
            .as_ref()
            .filter(|s| s.is_logged_in_with_data())
            .map(|s| s.secrets.account_name.as_str())
    }

    pub fn load_settings(&self) -> Result<Settings> {
        self.settings_store.load(self.user_tier())
    }

    pub async fn save_settings(&mut self, settings: &Settings) -> Result<()> {
        self.settings_store.save(settings)?;

        // Paid users push live feature updates to the active Local Agent connection (1:1 with Linux CLI)
        if !self.user_on_free_tier() && self.is_connection_active() {
            if let Some(conn) = ActiveConnectionState::load(&self.paths) {
                if let Some(session) = &self.session {
                    if let Some(meta) = &session.meta {
                        let kp =
                            VpnKeyPair::from_ed25519_base64(&session.secrets.ed25519_private_key_b64)?;
                        let features = build_agent_features(settings, &conn.label);
                        if let Err(e) = negotiate_local_agent(
                            &conn.domain,
                            &meta.certificate_pem,
                            &kp.ed25519_sk_pem(),
                            Some(features),
                            10,
                        )
                        .await
                        {
                            log::warn!("Live Local Agent feature update failed: {e}");
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn is_connection_active(&self) -> bool {
        is_tunnel_service_running() && ActiveConnectionState::load(&self.paths).is_some()
    }

    pub fn current_connection(&self) -> Option<ActiveConnectionState> {
        if is_tunnel_service_running() {
            ActiveConnectionState::load(&self.paths)
        } else {
            None
        }
    }

    /// Detects an active connection established by the official Proton VPN Windows desktop GUI.
    pub fn last_connected_record(&self) -> Option<LastServerRecord> {
        let saved = LastServerRecord::load(&self.paths);
        if let Some(active) = self.current_connection() {
            let exit_country = saved
                .as_ref()
                .filter(|r| r.server_name.eq_ignore_ascii_case(&active.server_name))
                .map(|r| r.exit_country.clone())
                .unwrap_or_default();
            return Some(LastServerRecord {
                server_name: active.server_name,
                exit_country,
                domain: active.domain,
                label: active.label,
                exit_ip: Some(active.exit_ip),
                server_ipv4: active.server_ipv4,
            });
        }
        saved
    }

    /// Detects an active connection established by the official Proton VPN Windows desktop GUI.
    pub fn current_gui_tunnel(&self) -> Option<crate::tunnel::gui_detector::GuiTunnelInfo> {
        crate::tunnel::gui_detector::detect_gui_tunnel()
    }

    /// Queries Proton's `/vpn/v1/location` endpoint (when signed in) to resolve the current exit IP.
    pub async fn fetch_live_location(&mut self) -> Option<LocationResponse> {
        let session = self.session.as_mut()?;
        if !session.is_logged_in_with_data() {
            return None;
        }
        let loc = self.api.fetch_location(session).await.ok()?;
        let saved = session.clone();
        let _ = self.session_store.save(&saved);
        Some(loc)
    }

    // --- Authentication ---

    pub async fn login(
        &mut self,
        username: &str,
        password: &str,
        human_verification: Option<&BrowserHumanVerification>,
    ) -> Result<LoginOutcome> {
        if let Some(existing) = &self.session {
            if existing.is_logged_in_with_data() {
                return Err(ProtonCliError::SignoutRequired);
            }
            // Previous partial session (uncompleted HV): clean it up
            self.logout().await?;
        }

        let kp = VpnKeyPair::generate();
        let (outcome, maybe_secrets) = self
            .api
            .authenticate(
                username,
                password,
                human_verification,
                kp.ed25519_sk_base64(),
            )
            .await?;

        if let Some(secrets) = maybe_secrets {
            let full = FullSession {
                secrets,
                meta: None,
            };
            self.session_store.save(&full)?;
            self.session = Some(full);

            // If no 2FA required, fetch full VPN account data & server list now
            if !outcome.twofa_required {
                self.finalize_login_fetch_session_data().await?;
            }
        }

        Ok(outcome)
    }

    pub async fn submit_2fa_code(&mut self, code: &str) -> Result<bool> {
        let Some(session) = self.session.as_mut() else {
            return Err(ProtonCliError::AuthenticationRequired);
        };
        let ok = self.api.submit_2fa_code(&mut session.secrets, code).await?;
        if ok {
            let cloned = session.clone();
            self.session_store.save(&cloned)?;
            self.finalize_login_fetch_session_data().await?;
        }
        Ok(ok)
    }

    pub async fn submit_human_verification(
        &mut self,
        hv: &BrowserHumanVerification,
    ) -> Result<LoginOutcome> {
        let Some(session) = self.session.as_mut() else {
            return Err(ProtonCliError::AuthenticationRequired);
        };
        let outcome = self.api.submit_human_verification(session, hv).await?;
        if !outcome.human_verification_required && !outcome.twofa_required {
            self.finalize_login_fetch_session_data().await?;
        }
        Ok(outcome)
    }

    pub async fn finalize_login_fetch_session_data(&mut self) -> Result<()> {
        let session = self
            .session
            .as_mut()
            .ok_or(ProtonCliError::AuthenticationRequired)?;

        let kp = VpnKeyPair::from_ed25519_base64(&session.secrets.ed25519_private_key_b64)?;
        let pk_pem = kp.ed25519_pk_pem();

        self.api.fetch_account_meta(session, &pk_pem, None).await?;
        let cfg = self.api.fetch_client_config(session).await?;
        let server_list = self.api.fetch_logicals(session, None).await?;

        let saved_session = session.clone();
        self.session_store.save(&saved_session)?;
        self.persist_client_config(&cfg)?;
        self.persist_server_list(&server_list)?;
        self.cached_client_config = Some(cfg);
        self.cached_server_list = Some(server_list);

        Ok(())
    }

    pub async fn logout(&mut self) -> Result<()> {
        if self.is_connection_active() {
            let _ = self.disconnect().await;
        }
        if let Some(session) = &self.session {
            self.api.logout(&session.secrets).await;
        }
        self.session_store.clear()?;
        self.settings_store.delete();
        ActiveConnectionState::clear(&self.paths);
        LastServerRecord::clear(&self.paths);
        self.session = None;
        self.cached_server_list = None;
        self.cached_client_config = None;
        Ok(())
    }

    // --- Server List & Location ---

    pub fn is_serverlist_expired(&self) -> bool {
        match &self.cached_server_list {
            None => true,
            Some(list) => list.is_expired() || list.is_loads_expired(),
        }
    }

    pub async fn get_updated_server_list(&mut self) -> Result<ServerListCache> {
        self.ensure_logged_in()?;

        let need_full = self
            .cached_server_list
            .as_ref()
            .map(|l| l.is_expired())
            .unwrap_or(true);

        if need_full {
            let prev = self.cached_server_list.clone();
            let session = self.session.as_mut().unwrap();
            let updated = self.api.fetch_logicals(session, prev.as_ref()).await?;
            let saved_session = session.clone();
            self.session_store.save(&saved_session)?;
            self.persist_server_list(&updated)?;
            self.cached_server_list = Some(updated.clone());
            return Ok(updated);
        }

        let need_loads = self
            .cached_server_list
            .as_ref()
            .map(|l| l.is_loads_expired())
            .unwrap_or(false);

        if need_loads {
            let session = self.session.as_mut().unwrap();
            let loads = self.api.fetch_loads(session).await?;
            let saved_session = session.clone();
            self.session_store.save(&saved_session)?;
            if let Some(list) = self.cached_server_list.as_mut() {
                list.update_loads(loads);
                let cloned = list.clone();
                self.persist_server_list(&cloned)?;
                return Ok(cloned);
            }
        }

        Ok(self.cached_server_list.clone().unwrap())
    }

    pub async fn get_updated_client_config(&mut self) -> Result<ClientConfigCache> {
        let need_fetch = self
            .cached_client_config
            .as_ref()
            .map(|c| c.is_expired())
            .unwrap_or(true);

        if need_fetch {
            if let Some(session) = self.session.as_mut() {
                if let Ok(cfg) = self.api.fetch_client_config(session).await {
                    let saved = session.clone();
                    let _ = self.session_store.save(&saved);
                    let _ = self.persist_client_config(&cfg);
                    self.cached_client_config = Some(cfg.clone());
                    return Ok(cfg);
                }
            }
        }

        Ok(self.cached_client_config.clone().unwrap_or_default())
    }

    pub fn validate_country_input(&self, country: &str) -> Result<String> {
        if country.len() == 2 {
            validate_country_code(country)
                .ok_or_else(|| ProtonCliError::InvalidCountryCode(country.to_string()))
        } else {
            get_country_code_for_name(country)
                .ok_or_else(|| ProtonCliError::InvalidCountryName(country.to_string()))
        }
    }

    pub async fn get_all_countries(&mut self) -> Result<Vec<CountrySummary>> {
        self.ensure_logged_in()?;
        let list = self.get_updated_server_list().await?;
        Ok(list.group_by_country())
    }

    /// 1:1 mirror of `Controller.find_logical_server` in `proton-vpn-cli/core/controller.py`.
    pub async fn find_logical_server(
        &mut self,
        server_name: Option<&str>,
        country: Option<&str>,
        city: Option<&str>,
        requested_features: u32,
        random_server: bool,
    ) -> Result<Option<LogicalServer>> {
        self.ensure_logged_in()?;

        let free_user = self.user_on_free_tier();
        let requesting_paying_feature = server_name.is_some()
            || country.is_some()
            || city.is_some()
            || requested_features != 0
            || random_server;

        if free_user && requesting_paying_feature {
            return Err(ProtonCliError::RequiresHigherTier);
        }

        let user_tier = self.user_tier();
        let server_list = self.get_updated_server_list().await?;

        if let Some(name) = server_name {
            let server = server_list.get_by_name(name)?.clone();
            return Ok(Some(server));
        }

        let country_code = if let Some(c) = country {
            Some(self.validate_country_input(c)?)
        } else {
            None
        };

        // Exclude Secure Core and Tor by default unless explicitly requested
        let default_excluded = FEATURE_SECURE_CORE | FEATURE_TOR;
        let exclude_features = default_excluded & !requested_features;

        let mut candidates: Vec<&LogicalServer> = server_list
            .logicals
            .iter()
            .filter(|s| {
                // Location filter
                if let Some(city_q) = city {
                    let matches_city = s
                        .city
                        .as_deref()
                        .map(|c| c.eq_ignore_ascii_case(city_q))
                        .unwrap_or(false);
                    if !matches_city {
                        return false;
                    }
                } else if let Some(ref cc) = country_code {
                    if !s.exit_country.eq_ignore_ascii_case(cc) {
                        return false;
                    }
                }

                // Feature filter
                if (s.features & exclude_features) != 0 {
                    return false;
                }
                if (s.features & requested_features) != requested_features {
                    return false;
                }

                // Availability & tier filter
                s.is_enabled() && s.tier <= user_tier
            })
            .collect();

        if candidates.is_empty() {
            if city.is_some() {
                return Err(ProtonCliError::ServerNotFound(format!(
                    "City '{}' not found or no servers available.",
                    city.unwrap()
                )));
            }
            return Ok(None);
        }

        if random_server {
            let mut rng = rand::thread_rng();
            Ok(candidates.choose(&mut rng).map(|s| (*s).clone()))
        } else {
            candidates.sort_by(|a, b| {
                a.score
                    .partial_cmp(&b.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            Ok(candidates.first().map(|s| (*s).clone()))
        }
    }

    /// Finds the fastest available server in `country_code`, preferring a different physical
    /// server (`domain`) than `exclude_domain` so reconnect yields a fresh server & IP subnet.
    pub async fn find_fastest_in_country_preferring_other(
        &mut self,
        country_code: &str,
        exclude_server_name: &str,
        exclude_domain: &str,
    ) -> Result<Option<LogicalServer>> {
        self.ensure_logged_in()?;
        let user_tier = self.user_tier();
        let server_list = self.get_updated_server_list().await?;

        let exclude_features = FEATURE_SECURE_CORE | FEATURE_TOR;
        let mut candidates: Vec<&LogicalServer> = server_list
            .logicals
            .iter()
            .filter(|s| {
                s.exit_country.eq_ignore_ascii_case(country_code)
                    && (s.features & exclude_features) == 0
                    && s.is_enabled()
                    && s.tier <= user_tier
            })
            .collect();

        if candidates.is_empty() {
            return Ok(None);
        }

        candidates.sort_by(|a, b| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // 1st preference: different physical server (different domain)
        let diff_domain = if !exclude_domain.is_empty() {
            candidates
                .iter()
                .find(|s| {
                    !s.name.eq_ignore_ascii_case(exclude_server_name)
                        && s.servers
                            .iter()
                            .any(|p| p.is_enabled() && !p.domain.eq_ignore_ascii_case(exclude_domain))
                })
                .copied()
        } else {
            None
        };

        // 2nd preference: different logical server name
        let preferred = diff_domain
            .or_else(|| {
                candidates
                    .iter()
                    .find(|s| !s.name.eq_ignore_ascii_case(exclude_server_name))
                    .copied()
            })
            .or_else(|| candidates.first().copied());

        Ok(preferred.cloned())
    }

    /// Finds a logical server on the SAME physical server (`domain`) with a DIFFERENT `label`
    /// (which maps to a different exit IP on the same physical machine).
    pub async fn find_same_physical_server_different_ip(
        &mut self,
        last_server_name: &str,
        domain: &str,
        exclude_label: &str,
    ) -> Result<Option<LogicalServer>> {
        self.ensure_logged_in()?;
        let user_tier = self.user_tier();
        let server_list = self.get_updated_server_list().await?;

        if domain.is_empty() {
            return Ok(None);
        }

        let mut siblings: Vec<&LogicalServer> = server_list
            .logicals
            .iter()
            .filter(|s| {
                s.is_enabled()
                    && s.tier <= user_tier
                    && !s.name.eq_ignore_ascii_case(last_server_name)
                    && s.servers.iter().any(|p| {
                        p.is_enabled()
                            && p.domain.eq_ignore_ascii_case(domain)
                            && p.label != exclude_label
                    })
            })
            .collect();

        if siblings.is_empty() {
            return Ok(None);
        }

        siblings.sort_by(|a, b| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok(siblings.first().map(|s| (*s).clone()))
    }

    // --- Connection Management ---

    pub async fn connect(&mut self, server: &LogicalServer) -> Result<ActiveConnectionState> {
        self.connect_with_selection(server, PhysicalSelection::Random)
            .await
    }

    pub async fn connect_with_selection(
        &mut self,
        server: &LogicalServer,
        selection: PhysicalSelection,
    ) -> Result<ActiveConnectionState> {
        self.ensure_logged_in()?;

        let settings = self.load_settings()?;
        let user_tier = self.user_tier();

        // Refresh certificate if expired or missing
        let needs_cert_refresh = self
            .session
            .as_ref()
            .map(|s| s.is_certificate_expired())
            .unwrap_or(true);
        if needs_cert_refresh {
            let session = self.session.as_mut().unwrap();
            let kp = VpnKeyPair::from_ed25519_base64(&session.secrets.ed25519_private_key_b64)?;
            let cert = self
                .api
                .fetch_certificate(session, &kp.ed25519_pk_pem(), Some(&settings))
                .await?;
            if let Some(meta) = session.meta.as_mut() {
                meta.certificate_pem = cert.certificate;
                meta.certificate_expiration = cert.expiration_time;
                meta.certificate_refresh_time = cert.refresh_time;
            }
            let saved = session.clone();
            self.session_store.save(&saved)?;
        }

        let client_config = self.get_updated_client_config().await?;
        let wg_port = client_config
            .default_ports
            .wireguard
            .udp
            .first()
            .copied()
            .unwrap_or(51820);

        let physical = match &selection {
            PhysicalSelection::Random => server.random_enabled_physical()?,
            PhysicalSelection::ExcludeExitIp(prev_ip) => {
                let (phys, changed) = server.physical_excluding_exit_ip(prev_ip)?;
                if !changed {
                    println!(
                        "Note: {} currently has only one active exit IP ({}); reconnecting to it.",
                        server.name, phys.exit_ip
                    );
                }
                phys
            }
            PhysicalSelection::ExactExitIp(target_ip) => {
                if let Some(phys) = server.physical_by_exit_ip(target_ip) {
                    phys
                } else {
                    return Err(ProtonCliError::ServerNotFound(format!(
                        "Previous exit IP '{target_ip}' is no longer available on {}.",
                        server.name
                    )));
                }
            }
        };
        let peer_pubkey = physical.x25519_public_key.as_deref().ok_or_else(|| {
            ProtonCliError::VpnConnectionFailed(format!(
                "Server {} has no WireGuard X25519 public key",
                server.name
            ))
        })?;

        let session = self.session.as_ref().unwrap();
        let meta = session
            .meta
            .as_ref()
            .ok_or(ProtonCliError::AuthenticationRequired)?;
        let kp = VpnKeyPair::from_ed25519_base64(&session.secrets.ed25519_private_key_b64)?;

        let wg_params = build_wireguard_params(
            kp.wg_private_key(),
            peer_pubkey.to_string(),
            physical.entry_ip.clone(),
            wg_port,
            &settings,
        );
        let conf_content = render_wireguard_config(&wg_params);
        let conf_path = self.paths.tunnel_config_file();

        // Write WireGuard config and start Windows tunnel service
        write_wireguard_config(&conf_path, &conf_content)?;

        // Enable Standard Kill Switch before bringing tunnel up (if configured)
        let killswitch_active = settings.killswitch == KillSwitchState::On;
        if killswitch_active {
            if let Err(e) = enable_standard_killswitch(&physical.entry_ip) {
                let _ = fs::remove_file(&conf_path);
                return Err(e);
            }
        }

        if let Err(e) = start_tunnel_service(&conf_path) {
            if killswitch_active {
                disable_killswitch();
            }
            let _ = fs::remove_file(&conf_path);
            return Err(e);
        }

        // Negotiate with Proton Local Agent (10.2.0.1:65432) over mTLS
        let agent_features = if user_tier > 0 {
            Some(build_agent_features(&settings, &physical.label))
        } else {
            None
        };

        let status_res = negotiate_local_agent(
            &physical.domain,
            &meta.certificate_pem,
            &kp.ed25519_sk_pem(),
            agent_features,
            15,
        )
        .await;

        let server_ipv4 = match status_res {
            Ok(status) => status
                .connection_details
                .and_then(|d| d.server_ipv4)
                .or_else(|| Some(physical.exit_ip.clone())),
            Err(ProtonCliError::VpnConnection2FARequired) => {
                // Same as Linux CLI: remain connected (jailed) and tell user to complete hardware 2FA
                let conn_state = ActiveConnectionState {
                    server_name: server.name.clone(),
                    server_id: server.id.clone(),
                    domain: physical.domain.clone(),
                    entry_ip: physical.entry_ip.clone(),
                    exit_ip: physical.exit_ip.clone(),
                    label: physical.label.clone(),
                    protocol: "wireguard".to_string(),
                    connected_at: chrono::Utc::now().timestamp(),
                    server_ipv4: Some(physical.exit_ip.clone()),
                    location_display: server.most_specific_location(),
                    killswitch_active,
                };
                let _ = conn_state.save(&self.paths);
                return Err(ProtonCliError::VpnConnection2FARequired);
            }
            Err(e) => {
                log::error!("Local Agent negotiation failed: {e}");
                let _ = self.disconnect().await;
                return Err(ProtonCliError::VpnConnectionFailed(e.to_string()));
            }
        };

        let conn_state = ActiveConnectionState {
            server_name: server.name.clone(),
            server_id: server.id.clone(),
            domain: physical.domain.clone(),
            entry_ip: physical.entry_ip.clone(),
            exit_ip: physical.exit_ip.clone(),
            label: physical.label.clone(),
            protocol: "wireguard".to_string(),
            connected_at: chrono::Utc::now().timestamp(),
            server_ipv4,
            location_display: server.most_specific_location(),
            killswitch_active,
        };
        conn_state.save(&self.paths)?;
        LastServerRecord::save(
            &self.paths,
            &LastServerRecord {
                server_name: server.name.clone(),
                exit_country: server.exit_country.clone(),
                domain: physical.domain.clone(),
                label: physical.label.clone(),
                exit_ip: Some(physical.exit_ip.clone()),
                server_ipv4: conn_state.server_ipv4.clone(),
            },
        );

        Ok(conn_state)
    }

    pub async fn disconnect(&mut self) -> Result<()> {
        let _ = stop_tunnel_service();
        disable_killswitch();
        let _ = fs::remove_file(self.paths.tunnel_config_file());
        ActiveConnectionState::clear(&self.paths);
        LastServerRecord::clear(&self.paths);
        Ok(())
    }

    // --- Persistence helpers ---

    fn persist_server_list(&self, list: &ServerListCache) -> Result<()> {
        self.paths.ensure_dirs()?;
        let json = serde_json::to_string(list)
            .map_err(|e| ProtonCliError::Storage(format!("Serialize serverlist: {e}")))?;
        fs::write(self.paths.serverlist_file(), json)
            .map_err(|e| ProtonCliError::Storage(format!("Write serverlist: {e}")))?;
        Ok(())
    }

    fn persist_client_config(&self, cfg: &ClientConfigCache) -> Result<()> {
        self.paths.ensure_dirs()?;
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| ProtonCliError::Storage(format!("Serialize clientconfig: {e}")))?;
        fs::write(self.paths.clientconfig_file(), json)
            .map_err(|e| ProtonCliError::Storage(format!("Write clientconfig: {e}")))?;
        Ok(())
    }
}
