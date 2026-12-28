use crate::api::models::*;
use crate::constants::{
    API_BASE_URL, API_CORE_VERSION, CERT_DURATION_MINUTES, LOCATION_REFRESH_INTERVAL_SECS,
    UNIX_EPOCH_HTTP,
};
use crate::crypto::pgp_modulus::verify_and_decode_modulus;
use crate::crypto::srp::SrpClient;
use crate::error::{ProtonCliError, Result};
use crate::storage::keyring::{FullSession, StoredAccountMeta, StoredSecrets};
use crate::storage::settings::Settings;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use std::time::Duration;

pub struct ProtonApiClient {
    http: Client,
    app_version: String,
    user_agent: String,
    timezone: Option<String>,
}

impl ProtonApiClient {
    pub fn new() -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| ProtonCliError::NetworkNotReachable(e.to_string()))?;

        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86-64",
            "aarch64" => "aarch64",
            other => other,
        };
        let app_version = format!("linux-vpn-cli@{API_CORE_VERSION}+{arch}");
        let user_agent = format!("ProtonVPN/{API_CORE_VERSION} (Windows; {arch})");
        let timezone = iana_time_zone::get_timezone().ok();

        Ok(Self {
            http,
            app_version,
            user_agent,
            timezone,
        })
    }

    fn base_headers(
        &self,
        secrets: Option<&StoredSecrets>,
        extra: Option<&[(&str, String)]>,
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&self.app_version) {
            headers.insert(HeaderName::from_static("x-pm-appversion"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&self.user_agent) {
            headers.insert(USER_AGENT, v);
        }
        if let Some(tz) = &self.timezone {
            if let Ok(v) = HeaderValue::from_str(tz) {
                headers.insert(HeaderName::from_static("x-pm-timezone"), v);
            }
        }
        if let Some(s) = secrets {
            if let Ok(v) = HeaderValue::from_str(&s.uid) {
                headers.insert(HeaderName::from_static("x-pm-uid"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&format!("Bearer {}", s.access_token)) {
                headers.insert(AUTHORIZATION, v);
            }
        }
        if let Some(extra_list) = extra {
            for (k, val) in extra_list {
                if let (Ok(name), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(val),
                ) {
                    headers.insert(name, hv);
                }
            }
        }
        headers
    }

    async fn raw_request(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<&Value>,
        secrets: Option<&StoredSecrets>,
        extra_headers: Option<&[(&str, String)]>,
    ) -> Result<(StatusCode, HeaderMap, Option<Value>)> {
        let url = format!("{API_BASE_URL}{endpoint}");
        log::info!("API {} {}", method, endpoint);

        let mut req = self
            .http
            .request(method, &url)
            .headers(self.base_headers(secrets, extra_headers));

        if let Some(json_body) = body {
            req = req.json(json_body);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ProtonCliError::NetworkNotReachable(e.to_string()))?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();

        if status == StatusCode::NOT_MODIFIED {
            return Ok((status, resp_headers, None));
        }

        let ct = resp_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct.contains("application/json") {
            return Err(ProtonCliError::NetworkNotReachable(format!(
                "API returned non-json response (HTTP {status}, Content-Type: {ct})"
            )));
        }

        let json_val: Value = resp.json().await.map_err(|e| ProtonCliError::ApiError {
            http_code: status.as_u16(),
            body_code: 0,
            message: format!("Invalid JSON response: {e}"),
            details: None,
        })?;

        let code = json_val.get("Code").and_then(|c| c.as_i64()).unwrap_or(0);
        if code != 1000 && code != 1001 {
            let msg = json_val
                .get("Error")
                .and_then(|e| e.as_str())
                .unwrap_or("API request failed")
                .to_string();
            let details = json_val.get("Details").cloned();
            return Err(ProtonCliError::ApiError {
                http_code: status.as_u16(),
                body_code: code,
                message: msg,
                details,
            });
        }

        Ok((status, resp_headers, Some(json_val)))
    }

    /// Authenticated request with automatic 401 refresh and transient retry (408/502/429/503).
    pub async fn authed_request(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<&Value>,
        session: &mut FullSession,
        extra_headers: Option<&[(&str, String)]>,
    ) -> Result<(StatusCode, HeaderMap, Option<Value>)> {
        let mut attempts = 3;
        let mut last_err = None;

        while attempts > 0 {
            attempts -= 1;
            match self
                .raw_request(
                    method.clone(),
                    endpoint,
                    body,
                    Some(&session.secrets),
                    extra_headers,
                )
                .await
            {
                Ok(res) => return Ok(res),
                Err(ProtonCliError::ApiError {
                    http_code: 401, ..
                }) => {
                    if self.refresh_tokens(&mut session.secrets).await? {
                        continue;
                    }
                    return Err(ProtonCliError::AuthenticationRequired);
                }
                Err(ProtonCliError::ApiError {
                    http_code: 408 | 502,
                    ..
                }) => {
                    continue;
                }
                Err(
                    e @ ProtonCliError::ApiError {
                        http_code: 429 | 503,
                        ..
                    },
                ) => {
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_secs(4)).await;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ProtonCliError::NetworkNotReachable("API request exhausted retries".into())
        }))
    }

    pub async fn refresh_tokens(&self, secrets: &mut StoredSecrets) -> Result<bool> {
        let payload = json!({
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RefreshToken": secrets.refresh_token,
            "RedirectURI": "http://protonmail.ch"
        });
        match self
            .raw_request(Method::POST, "/auth/refresh", Some(&payload), Some(secrets), None)
            .await
        {
            Ok((_, _, Some(val))) => {
                let parsed: RefreshResponse = serde_json::from_value(val).map_err(|e| {
                    ProtonCliError::Storage(format!("Failed parsing refresh response: {e}"))
                })?;
                secrets.access_token = parsed.access_token;
                secrets.refresh_token = parsed.refresh_token;
                secrets.scopes = parsed.scopes;
                Ok(true)
            }
            Err(ProtonCliError::ApiError {
                http_code: 400 | 422,
                ..
            }) => Ok(false),
            Err(e) => {
                log::warn!("Token refresh failed: {e}");
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// SRP-6a authentication against `/auth/info` and `/auth`.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        human_verification: Option<&BrowserHumanVerification>,
        ed25519_key_b64: String,
    ) -> Result<(LoginOutcome, Option<StoredSecrets>)> {
        let mut hv_headers: Vec<(&str, String)> = Vec::new();
        if let Some(hv) = human_verification {
            hv_headers.push(("x-pm-human-verification-token", hv.token.clone()));
            hv_headers.push(("x-pm-human-verification-token-type", hv.token_type.clone()));
        }
        let extra = if hv_headers.is_empty() {
            None
        } else {
            Some(hv_headers.as_slice())
        };

        let info_payload = json!({ "Username": username });
        let (_, _, info_val) = match self
            .raw_request(Method::POST, "/auth/info", Some(&info_payload), None, extra)
            .await
        {
            Ok(v) => v,
            Err(ProtonCliError::ApiError {
                http_code,
                body_code,
                message,
                details,
            }) => {
                if let Some(hv) =
                    BrowserHumanVerification::from_api_error(http_code, body_code, &details)
                {
                    return Ok((
                        LoginOutcome {
                            authenticated: false,
                            twofa_required: false,
                            fido2_supported: false,
                            human_verification_required: true,
                            human_verification: Some(hv),
                        },
                        None,
                    ));
                }
                if body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE {
                    return Ok((
                        LoginOutcome {
                            authenticated: false,
                            twofa_required: false,
                            fido2_supported: false,
                            human_verification_required: true,
                            human_verification: None,
                        },
                        None,
                    ));
                }
                return Err(ProtonCliError::ApiError {
                    http_code,
                    body_code,
                    message,
                    details,
                });
            }
            Err(e) => return Err(e),
        };

        let info: AuthInfoResponse = serde_json::from_value(info_val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid /auth/info response: {e}")))?;

        // Verify PGP signature on SRP modulus against Proton's pinned key
        let modulus = verify_and_decode_modulus(&info.modulus)?;
        let server_ephemeral = B64
            .decode(info.server_ephemeral.trim())
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid ServerEphemeral base64: {e}")))?;
        let salt = B64
            .decode(info.salt.trim())
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid Salt base64: {e}")))?;

        let mut srp = SrpClient::new(password, &modulus)?;
        let client_ephemeral = srp.get_challenge();
        let client_proof = srp.process_challenge(&salt, &server_ephemeral, info.version)?;

        let auth_payload = json!({
            "Username": username,
            "ClientEphemeral": B64.encode(&client_ephemeral),
            "ClientProof": B64.encode(&client_proof),
            "SRPSession": info.srp_session,
        });

        let (_, _, auth_val) = match self
            .raw_request(Method::POST, "/auth", Some(&auth_payload), None, extra)
            .await
        {
            Ok(v) => v,
            Err(ProtonCliError::ApiError {
                http_code,
                body_code,
                message,
                details,
            }) => {
                if body_code == 8002 {
                    return Err(ProtonCliError::AuthenticationFailed);
                }
                if let Some(hv) =
                    BrowserHumanVerification::from_api_error(http_code, body_code, &details)
                {
                    return Ok((
                        LoginOutcome {
                            authenticated: false,
                            twofa_required: false,
                            fido2_supported: false,
                            human_verification_required: true,
                            human_verification: Some(hv),
                        },
                        None,
                    ));
                }
                if body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE {
                    return Ok((
                        LoginOutcome {
                            authenticated: false,
                            twofa_required: false,
                            fido2_supported: false,
                            human_verification_required: true,
                            human_verification: None,
                        },
                        None,
                    ));
                }
                return Err(ProtonCliError::ApiError {
                    http_code,
                    body_code,
                    message,
                    details,
                });
            }
            Err(e) => return Err(e),
        };

        let auth: AuthResponse = serde_json::from_value(auth_val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid /auth response: {e}")))?;

        let server_proof_b64 = match auth.server_proof {
            Some(sp) => sp,
            None => return Err(ProtonCliError::AuthenticationFailed),
        };
        let server_proof = B64
            .decode(server_proof_b64.trim())
            .map_err(|e| ProtonCliError::Crypto(format!("Invalid ServerProof base64: {e}")))?;

        if !srp.verify_session(&server_proof) || !srp.is_authenticated() {
            return Err(ProtonCliError::Crypto("Invalid server proof".into()));
        }

        let twofa_required = auth.scopes.iter().any(|s| s == "twofactor");
        let fido2_supported = auth
            .two_fa
            .as_ref()
            .and_then(|v| v.get("FIDO2"))
            .and_then(|f| f.get("AuthenticationOptions"))
            .and_then(|o| o.get("publicKey"))
            .is_some();

        let secrets = StoredSecrets {
            uid: auth.uid,
            access_token: auth.access_token,
            refresh_token: auth.refresh_token,
            scopes: auth.scopes,
            account_name: username.to_string(),
            ed25519_private_key_b64: ed25519_key_b64,
        };

        Ok((
            LoginOutcome {
                authenticated: true,
                twofa_required,
                fido2_supported,
                human_verification_required: false,
                human_verification: None,
            },
            Some(secrets),
        ))
    }

    pub async fn submit_2fa_code(
        &self,
        secrets: &mut StoredSecrets,
        code: &str,
    ) -> Result<bool> {
        let payload = json!({ "TwoFactorCode": code.trim() });
        match self
            .raw_request(Method::POST, "/auth/2fa", Some(&payload), Some(secrets), None)
            .await
        {
            Ok((_, _, Some(val))) => {
                let parsed: TwoFaResponse = serde_json::from_value(val)
                    .map_err(|e| ProtonCliError::Storage(format!("Invalid /auth/2fa: {e}")))?;
                secrets.scopes = parsed.scopes;
                Ok(parsed.code == 1000)
            }
            Err(ProtonCliError::ApiError {
                http_code: 401,
                body_code,
                ..
            }) => {
                if body_code == 8002 {
                    return Err(ProtonCliError::Authentication2FAFailed);
                }
                Ok(false)
            }
            Err(ProtonCliError::ApiError { body_code: 8002, .. }) => {
                Err(ProtonCliError::Authentication2FAFailed)
            }
            Err(e) => Err(e),
            _ => Ok(false),
        }
    }

    pub async fn submit_human_verification(
        &self,
        session: &mut FullSession,
        hv: &BrowserHumanVerification,
    ) -> Result<LoginOutcome> {
        let extra = [
            ("x-pm-human-verification-token", hv.token.clone()),
            ("x-pm-human-verification-token-type", hv.token_type.clone()),
        ];
        match self
            .authed_request(Method::GET, "/vpn/v2", None, session, Some(&extra))
            .await
        {
            Ok(_) => Ok(LoginOutcome {
                authenticated: true,
                twofa_required: false,
                fido2_supported: false,
                human_verification_required: false,
                human_verification: None,
            }),
            Err(ProtonCliError::ApiError {
                http_code,
                body_code,
                message,
                details,
            }) => {
                if let Some(next_hv) =
                    BrowserHumanVerification::from_api_error(http_code, body_code, &details)
                {
                    return Ok(LoginOutcome {
                        authenticated: true,
                        twofa_required: false,
                        fido2_supported: false,
                        human_verification_required: true,
                        human_verification: Some(next_hv),
                    });
                }
                if body_code == INVALID_HUMAN_VERIFICATION_TOKEN_CODE {
                    return Ok(LoginOutcome {
                        authenticated: true,
                        twofa_required: false,
                        fido2_supported: false,
                        human_verification_required: true,
                        human_verification: None,
                    });
                }
                Err(ProtonCliError::ApiError {
                    http_code,
                    body_code,
                    message,
                    details,
                })
            }
            Err(e) => Err(e),
        }
    }

    pub async fn logout(&self, secrets: &StoredSecrets) {
        let _ = self
            .raw_request(Method::DELETE, "/auth", None, Some(secrets), None)
            .await;
    }

    pub async fn fetch_vpn_info(&self, session: &mut FullSession) -> Result<VpnInfo> {
        let (_, _, val) = self
            .authed_request(Method::GET, "/vpn/v2", None, session, None)
            .await?;
        let parsed: VpnInfoResponse = serde_json::from_value(val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Storage(format!("Invalid /vpn/v2 response: {e}")))?;
        Ok(parsed.vpn)
    }

    pub async fn fetch_certificate(
        &self,
        session: &mut FullSession,
        client_public_key_pem: &str,
        settings: Option<&Settings>,
    ) -> Result<CertificateResponse> {
        let mut req = json!({
            "ClientPublicKey": client_public_key_pem,
            "Duration": format!("{CERT_DURATION_MINUTES} min"),
        });

        if let Some(s) = settings {
            let mut features = serde_json::Map::new();
            if !s.moderate_nat {
                features.insert("RandomNAT".into(), json!(false));
            }
            if !s.vpn_accelerator {
                features.insert("SplitTCP".into(), json!(false));
            }
            if s.port_forwarding {
                features.insert("PortForwarding".into(), json!(true));
            }
            if s.netshield.to_u8() != 0 {
                features.insert("NetShieldLevel".into(), json!(s.netshield.to_u8()));
            }
            if !features.is_empty() {
                req["Features"] = Value::Object(features);
            }
        }

        let (_, _, val) = self
            .authed_request(
                Method::POST,
                "/vpn/v1/certificate",
                Some(&req),
                session,
                None,
            )
            .await?;
        serde_json::from_value(val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Storage(format!("Invalid /vpn/v1/certificate: {e}")))
    }

    pub async fn fetch_location(&self, session: &mut FullSession) -> Result<LocationResponse> {
        let (_, _, val) = self
            .authed_request(Method::GET, "/vpn/v1/location", None, session, None)
            .await?;
        serde_json::from_value(val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Storage(format!("Invalid /vpn/v1/location: {e}")))
    }

    pub async fn fetch_client_config(&self, session: &mut FullSession) -> Result<ClientConfigCache> {
        let (_, _, val) = self
            .authed_request(Method::GET, "/vpn/v2/clientconfig", None, session, None)
            .await?;
        let mut cfg: ClientConfigCache = serde_json::from_value(val.unwrap_or(Value::Null))
            .map_err(|e| ProtonCliError::Storage(format!("Invalid /vpn/v2/clientconfig: {e}")))?;
        cfg.expiration_time = ClientConfigCache::next_expiration();
        Ok(cfg)
    }

    pub async fn fetch_logicals(
        &self,
        session: &mut FullSession,
        cached: Option<&ServerListCache>,
    ) -> Result<ServerListCache> {
        let mut headers = Vec::new();
        if let Some(netzone) = session
            .meta
            .as_ref()
            .and_then(|m| truncate_ipv4(&m.location_ip))
        {
            headers.push(("X-PM-netzone", netzone));
        }
        let modified_since = cached
            .map(|c| c.last_modified_time.clone())
            .unwrap_or_else(|| UNIX_EPOCH_HTTP.to_string());
        headers.push(("If-Modified-Since", modified_since));

        let (status, resp_headers, val) = self
            .authed_request(
                Method::GET,
                "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true",
                None,
                session,
                Some(&headers),
            )
            .await?;

        let last_modified = resp_headers
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let user_tier = session.user_tier();

        if status == StatusCode::NOT_MODIFIED {
            if let Some(prev) = cached {
                let mut updated = prev.clone();
                updated.expiration_time = ServerListCache::next_logicals_expiration();
                updated.loads_expiration_time = ServerListCache::next_loads_expiration();
                if let Some(lm) = last_modified {
                    updated.last_modified_time = lm;
                }
                return Ok(updated);
            }
        }

        let json = val.unwrap_or(Value::Null);
        let logicals_val = json
            .get("LogicalServers")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]));
        let logicals: Vec<LogicalServer> = serde_json::from_value(logicals_val)
            .map_err(|e| ProtonCliError::Storage(format!("Invalid LogicalServers JSON: {e}")))?;

        Ok(ServerListCache::new(logicals, user_tier, last_modified))
    }

    pub async fn fetch_loads(
        &self,
        session: &mut FullSession,
    ) -> Result<Vec<ServerLoadItem>> {
        let mut headers = Vec::new();
        if let Some(netzone) = session
            .meta
            .as_ref()
            .and_then(|m| truncate_ipv4(&m.location_ip))
        {
            headers.push(("X-PM-netzone", netzone));
        }
        let (_, _, val) = self
            .authed_request(Method::GET, "/vpn/v1/loads", None, session, Some(&headers))
            .await?;

        let json = val.unwrap_or(Value::Null);
        let arr = json
            .get("LogicalServers")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]));
        serde_json::from_value(arr)
            .map_err(|e| ProtonCliError::Storage(format!("Invalid /vpn/v1/loads JSON: {e}")))
    }

    /// Populates `session.meta` (vpn_info, certificate, location) after successful login/2FA.
    pub async fn fetch_account_meta(
        &self,
        session: &mut FullSession,
        client_public_key_pem: &str,
        settings: Option<&Settings>,
    ) -> Result<StoredAccountMeta> {
        let vpn_info = self.fetch_vpn_info(session).await?;
        let cert = self
            .fetch_certificate(session, client_public_key_pem, settings)
            .await?;
        let loc = self.fetch_location(session).await?;

        let meta = StoredAccountMeta {
            max_tier: vpn_info.max_tier,
            plan_name: vpn_info.plan_name,
            plan_title: vpn_info.plan_title,
            max_connect: vpn_info.max_connect,
            vpn_username: vpn_info.name,
            vpn_password: vpn_info.password,
            certificate_pem: cert.certificate,
            certificate_expiration: cert.expiration_time,
            certificate_refresh_time: cert.refresh_time,
            location_ip: loc.ip,
            location_country: loc.country,
            location_lat: loc.lat,
            location_long: loc.long,
            location_isp: loc.isp,
            location_expiration: chrono::Utc::now().timestamp() + LOCATION_REFRESH_INTERVAL_SECS,
        };
        session.meta = Some(meta.clone());
        Ok(meta)
    }
}

pub fn truncate_ipv4(ip: &str) -> Option<String> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        Some(format!("{}.{}.{}.0", parts[0], parts[1], parts[2]))
    } else {
        None
    }
}
