pub mod messages;

use crate::constants::LOCAL_AGENT_ADDR;
use crate::error::{ProtonCliError, Result};
use crate::local_agent::messages::*;
use crate::storage::settings::Settings;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Official Proton VPN Local Agent Root + Intermediate CA (from python-proton-vpn-local-agent).
const PROTON_VPN_ROOT_CA_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
MIIFnTCCA4WgAwIBAgIUCI574SM3Lyh47GyNl0WAOYrqb5QwDQYJKoZIhvcNAQEL
BQAwXjELMAkGA1UEBhMCQ0gxHzAdBgNVBAoMFlByb3RvbiBUZWNobm9sb2dpZXMg
QUcxEjAQBgNVBAsMCVByb3RvblZQTjEaMBgGA1UEAwwRUHJvdG9uVlBOIFJvb3Qg
Q0EwHhcNMTkxMDE3MDgwNjQxWhcNMzkxMDEyMDgwNjQxWjBeMQswCQYDVQQGEwJD
SDEfMB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJv
dG9uVlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTCCAiIwDQYJKoZIhvcN
AQEBBQADggIPADCCAgoCggIBAMkUT7zMUS5C+NjQ7YoGpVFlfbN9HFgG4JiKfHB8
QxnPPRgyTi0zVOAj1ImsRilauY8Ddm5dQtd8qcApoz6oCx5cFiiSQG2uyhS/59Zl
5wqIkw1o+CgwZgeWkq04lcrxhhfPgJZRFjrYVezy/Z2Ssd18s3/FFNQ+2iV1KC2K
z8eSPr50u+l9vEKsKiNGkJTdlWjoDKZM2C15i/h8Smi+PdJlx7WMTtYoVC1Fzq0r
aCPDQl18kspu11b6d8ECPWghKcDIIKuA0r0nGqF1GvH1AmbC/xUaNrKgz9AfioZL
MP/l22tVG3KKM1ku0eYHX7NzNHgkM2JKnBBannImQQBGTAcvvUlnfF3AHx4vzx7H
ahpBz8ebThx2uv+vzu8lCVEcKjQObGwLbAONJN2enug8hwSSZQv7tz7onDQWlYh0
El5fnkrEQGbukNnSyOqTwfobvBllIPzBqdO38eZFA0YTlH9plYjIjPjGl931lFAA
3G9t0x7nxAauLXN5QVp1yoF1tzXc5kN0SFAasM9VtVEOSMaGHLKhF+IMyVX8h5Iu
IRC8u5O672r7cHS+Dtx87LjxypqNhmbf1TWyLJSoh0qYhMr+BbO7+N6zKRIZPI5b
MXc8Be2pQwbSA4ZrDvSjFC9yDXmSuZTyVo6Bqi/KCUZeaXKof68oNxVYeGowNeQd
g/znAgMBAAGjUzBRMB0GA1UdDgQWBBR44WtTuEKCaPPUltYEHZoyhJo+4TAfBgNV
HSMEGDAWgBR44WtTuEKCaPPUltYEHZoyhJo+4TAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4ICAQBBmzCQlHxOJ6izys3TVpaze+rUkA9GejgsB2DZXIcm
4Lj/SNzQsPlZRu4S0IZV253dbE1DoWlHanw5lnXwx8iU82X7jdm/5uZOwj2NqSqT
bTn0WLAC6khEKKe5bPTf18UOcwN82Le3AnkwcNAaBO5/TzFQVgnVedXr2g6rmpp9
gdedeEl9acB7xqfYfkrmijqYMm+xeG2rXaanch3HjweMDuZdT/Ub5G6oir0Kowft
lA1ytjXRg+X+yWymTpF/zGLYfSodWWjMKhpzZtRJZ+9B0pWXUyY7SuCj5T5SMIAu
x3NQQ46wSbHRolIlwh7zD7kBgkyLe7ByLvGFKa2Vw4PuWjqYwrRbFjb2+EKAwPu6
VTWz/QQTU8oJewGFipw94Bi61zuaPvF1qZCHgYhVojRy6KcqncX2Hx9hjfVxspBZ
DrVH6uofCmd99GmVu+qizybWQTrPaubfc/a2jJIbXc2bRQjYj/qmjE3hTlmO3k7V
EP6i8CLhEl+dX75aZw9StkqjdpIApYwX6XNDqVuGzfeTXXclk4N4aDPwPFM/Yo/e
KnvlNlKbljWdMYkfx8r37aOHpchH34cv0Jb5Im+1H07ywnshXNfUhRazOpubJRHn
bjDuBwWS1/Vwp5AJ+QHsPXhJdl3qHc1szJZVJb3VyAWvG/bWApKfFuZX18tiI4N0
EA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFjDCCA3SgAwIBAgIBBDANBgkqhkiG9w0BAQsFADBeMQswCQYDVQQGEwJDSDEf
MB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJvdG9u
VlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTAeFw0yMjAxMTQxNjQ4MTBa
Fw0zMjAxMTIxNjQ4NDBaMEoxCzAJBgNVBAYTAkNIMRUwEwYDVQQKEwxQcm90b25W
UE4gQUcxJDAiBgNVBAMTG1Byb3RvblZQTiBJbnRlcm1lZGlhdGUgQ0EgMTCCAiIw
DQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBANv3uwQMFjYOx74taxadhczLbjCT
uT73jMz09EqFNv7O7UesXfYJ6kQgYV9YyE86znP4xbsswNUZYh+XdZUpOoP6Zu3t
R/iiYiuzi6jVYrJ66G89nPqS2mm5dn8Fbb8CRWkJygm8AdlYkDwYNldhDUrERlQd
CRDGsYYg/98dded+5pXnSG8Y/+iuLM6/YYhkUVQeCfq1L6XguSwu8CuvJjIjjE1P
ptUHa3Hc3tGziVydltKynxWlqb1dJqinGKiBZvYnoiV4motpFYwhc3Wd09JLPzeo
bhD2IAZ2evSatikMWDingEv1EJXpI+V/E2AK3xHKSkhw+YZx99tNxCiOu3U5BFAr
eZR3j2YnZzX1nEv9p02IGaWzzYJPNED0zSO2w07uthSmKcxA39VTvs91lptbcV7V
TxoJY0SErHIeVS3Scrnr7WvoOTuu3M3SCRqe6oI9oJZMOdfNsceBdvG+qlpOFICo
BjO53W4BK8KahzTd/PWlBRiVJ3UVv8xXwUDA+o9834DXVAobaAHXQtM9jNobqT98
FXhZktjOQEA2UORL581ZPxfKeHLRcgWJ5dmPsDBGy/L6/qW/yrm6DUDAdN5+q41+
gSNEjNBjLBJQFUmDk3l6Qxiu0uEDQ98oFvGHk5US2Kbj0OAq1RpiDjHci/536yua
9rTC+cxekTM2asdXAgMBAAGjaTBnMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8E
CDAGAQH/AgEAMB8GA1UdIwQYMBaAFHjha1O4QoJo89SW1gQdmjKEmj7hMCAGA1Ud
JQEB/wQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAgEA
fFMtLGksBmCWBbLu5SJW+6/8EtOoGD+QbCRc7kCpsKZOqgwKuVeEQHsTCJgeSyWM
XXnD5mqtEKcgaJ8bjgE2YkPPajiqnqAYPxJ4xCUXELY+Tm6LMifAuxtGIC9M04Cy
IIe44OtblEQDP+JB++TLKbwnj/+TAC7537eGxZa3Jesc4YUD2qUTp2Zqqo2Tzqib
iyuGCeVfc+OiG0xcZls9lvYOIAcEIqxvWEwgSCJUul1567b3/mKe5S2SkpY6du29
I3k3qhvSvrA1WtBlqAAeggLiQ5DE47LIMdJU+roYmk4TAJmibI2nKoonf1+OBF/S
Zg04xEd18dtAoX1CjgTHlIeNQzeGV6O0/jhn3BfNWB2a2A8u5mVxDyOG3ZJEjdKC
eiv6r/iEGI7BwOe3WSdvcmNpsa+UehbupN9azRyhEykXmG+LGF5DEylLxK128tdD
0rl3p1qEWcRYIdzE8iS7rp0y0wD0pz0ye80OyGXJYc3Y8WSxPVQL/t35x7gaKnIW
8S0Goqe7Or/F3bxYXh+kk1ARZyF0bmH/yOlkstV7ETsL7OB8aDEvlc/BG80bU68m
cQDquPP1RszuksYu6pGZPtwra23Wuo8alsxVg4aJhhIKP/iocJdWKnodMMAIF23N
+WPATcqIu3YrtUFWnNHGAa/z3xBx3VwPMGIOcmfVl4E=
-----END CERTIFICATE-----
"#;

pub fn build_agent_features(settings: &Settings, server_label: &str) -> AgentFeatures {
    AgentFeatures {
        netshield_level: Some(settings.netshield.to_u8()),
        randomized_nat: Some(!settings.moderate_nat),
        split_tcp: Some(settings.vpn_accelerator),
        port_forwarding: Some(settings.port_forwarding),
        forwarded_port: None,
        jail: None,
        bouncing: if server_label.is_empty() {
            None
        } else {
            Some(server_label.to_string())
        },
    }
}

/// Connects to the Proton VPN Local Agent (`10.2.0.1:65432`) over mTLS,
/// applies features (if paid tier) or requests status, and returns the `StatusMessage`.
pub async fn negotiate_local_agent(
    server_domain: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
    features_to_apply: Option<AgentFeatures>,
    timeout_secs: u64,
) -> Result<StatusMessage> {
    let mut root_store = RootCertStore::empty();
    let mut ca_cursor = Cursor::new(PROTON_VPN_ROOT_CA_PEM);
    for cert in rustls_pemfile::certs(&mut ca_cursor) {
        let cert = cert.map_err(|e| ProtonCliError::LocalAgent(format!("CA parse: {e}")))?;
        root_store
            .add(cert)
            .map_err(|e| ProtonCliError::LocalAgent(format!("CA add: {e}")))?;
    }

    let mut cert_cursor = Cursor::new(client_cert_pem);
    let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
        .filter_map(|c| c.ok())
        .collect();
    if client_certs.is_empty() {
        return Err(ProtonCliError::LocalAgent(
            "No client certificate found".into(),
        ));
    }

    let mut key_cursor = Cursor::new(client_key_pem);
    let client_key = rustls_pemfile::private_key(&mut key_cursor)
        .map_err(|e| ProtonCliError::LocalAgent(format!("Private key parse: {e}")))?
        .ok_or_else(|| ProtonCliError::LocalAgent("No private key found".into()))?;

    #[allow(deprecated)]
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| ProtonCliError::LocalAgent(format!("TLS config: {e}")))?
    .with_root_certificates(root_store)
    .with_client_auth_cert(client_certs, client_key)
    .map_err(|e| ProtonCliError::LocalAgent(format!("Client auth cert: {e}")))?;

    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(server_domain.to_string())
        .map_err(|e| ProtonCliError::LocalAgent(format!("Invalid server domain: {e}")))?;

    // Retry TCP connection briefly while WireGuard tunnel finishes handshake
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let tcp_stream = loop {
        match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(LOCAL_AGENT_ADDR))
            .await
        {
            Ok(Ok(stream)) => break stream,
            Ok(Err(e)) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(ProtonCliError::LocalAgent(format!(
                        "Could not connect to Local Agent at {LOCAL_AGENT_ADDR}: {e}"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(ProtonCliError::LocalAgent(format!(
                        "Timed out connecting to Local Agent at {LOCAL_AGENT_ADDR}"
                    )));
                }
            }
        }
    };

    let remaining = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(Duration::from_secs(3));
    let mut tls_stream = tokio::time::timeout(remaining, connector.connect(server_name, tcp_stream))
        .await
        .map_err(|_| ProtonCliError::LocalAgent("TLS handshake timed out".into()))?
        .map_err(|e| ProtonCliError::LocalAgent(format!("TLS handshake failed: {e}")))?;

    // Send features-set (paid) or status-get (free/query)
    let expected_bouncing = features_to_apply.as_ref().and_then(|f| f.bouncing.clone());
    let request = match features_to_apply {
        Some(feats) => Request::new_features_set(feats),
        None => Request::new_status_get(),
    };
    send_frame(&mut tls_stream, &request).await?;

    // Read responses until we receive a StatusMessage whose bouncing label matches
    // what we requested (Local Agent often sends an initial pre-apply status frame first,
    // followed by a second status frame after applying features-set / bouncing).
    let read_timeout = Duration::from_secs(timeout_secs);
    let status = tokio::time::timeout(read_timeout, async {
        let mut last_status: Option<StatusMessage> = None;
        loop {
            let next_timeout = if last_status.is_some() {
                Duration::from_secs(3)
            } else {
                read_timeout
            };
            let resp = match tokio::time::timeout(next_timeout, recv_frame(&mut tls_stream)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    if let Some(st) = last_status {
                        return Ok(st);
                    }
                    return Err(e);
                }
                Err(_) => {
                    if let Some(st) = last_status {
                        return Ok(st);
                    }
                    return Err(ProtonCliError::LocalAgent(
                        "Timed out waiting for Local Agent status".into(),
                    ));
                }
            };

            if let Some(err) = resp.error {
                log::warn!("Local Agent error {}: {}", err.code, err.description);
                return Err(ProtonCliError::LocalAgent(format!(
                    "Local Agent error {}: {}",
                    err.code, err.description
                )));
            }
            if let Some(st) = resp.status {
                if st.state == AgentState::HardJailed {
                    return Ok(st);
                }
                let bouncing_matches = match &expected_bouncing {
                    Some(exp) => st
                        .features
                        .as_ref()
                        .and_then(|f| f.bouncing.as_deref())
                        .map(|actual| actual == exp.as_str())
                        .unwrap_or(false),
                    None => true,
                };
                if bouncing_matches {
                    return Ok(st);
                }
                log::info!(
                    "Received initial Local Agent status (bouncing={:?}), waiting for {:?}",
                    st.features.as_ref().and_then(|f| f.bouncing.as_deref()),
                    expected_bouncing
                );
                last_status = Some(st);
            }
        }
    })
    .await
    .map_err(|_| ProtonCliError::LocalAgent("Timed out waiting for Local Agent status".into()))??;

    let _ = tls_stream.shutdown().await;

    if status.state == AgentState::HardJailed {
        if let Some(reason) = &status.reason {
            if is_2fa_reason(reason.code) {
                return Err(ProtonCliError::VpnConnection2FARequired);
            }
            if is_max_sessions_reason(reason.code) {
                return Err(ProtonCliError::VpnConnectionFailed(format!(
                    "Maximum concurrent VPN sessions reached ({})",
                    reason.description
                )));
            }
            if reason.code == REASON_CODE_CERTIFICATE_EXPIRED
                || reason.code == REASON_CODE_CERTIFICATE_REVOKED
            {
                return Err(ProtonCliError::LocalAgent(format!(
                    "Certificate rejected by server ({}): {}",
                    reason.code, reason.description
                )));
            }
            return Err(ProtonCliError::VpnConnectionFailed(format!(
                "Server jailed connection ({}): {}",
                reason.code, reason.description
            )));
        }
        return Err(ProtonCliError::VpnConnectionFailed(
            "Connection hard-jailed by VPN server".into(),
        ));
    }

    Ok(status)
}

async fn send_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, req: &Request) -> Result<()> {
    let payload = serde_json::to_vec(req)
        .map_err(|e| ProtonCliError::LocalAgent(format!("Serialize request: {e}")))?;
    let len = (payload.len() as u32).to_be_bytes();
    writer
        .write_all(&len)
        .await
        .map_err(|e| ProtonCliError::LocalAgent(format!("Write frame length: {e}")))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| ProtonCliError::LocalAgent(format!("Write frame payload: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| ProtonCliError::LocalAgent(format!("Flush frame: {e}")))?;
    Ok(())
}

async fn recv_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Response> {
    let len = reader
        .read_u32()
        .await
        .map_err(|e| ProtonCliError::LocalAgent(format!("Read frame length: {e}")))?
        as usize;
    if len > 1024 * 1024 {
        return Err(ProtonCliError::LocalAgent("Oversized Local Agent frame".into()));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| ProtonCliError::LocalAgent(format!("Read frame payload: {e}")))?;
    serde_json::from_slice(&buf)
        .map_err(|e| ProtonCliError::LocalAgent(format!("Parse Local Agent JSON: {e}")))
}
