pub mod gui_detector;
pub mod killswitch;
pub mod wireguard_service;

use crate::constants::{
    WG_IPV4_ADDRESS, WG_IPV4_ALLOWED_IP, WG_IPV4_DNS, WG_IPV6_ADDRESS, WG_IPV6_ALLOWED_IP,
    WG_IPV6_DNS,
};
use crate::error::{ProtonCliError, Result};
use crate::storage::settings::Settings;
use std::fs;
use std::path::Path;

pub struct WireGuardTunnelParams {
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint_ip: String,
    pub endpoint_port: u16,
    pub enable_ipv6: bool,
    pub dns_servers: Vec<String>,
}

/// Builds the WireGuard `.conf` parameters identically to `wireguard.py` in `python-proton-vpn-api-core`.
pub fn build_wireguard_params(
    wg_private_key: String,
    server_public_key: String,
    server_entry_ip: String,
    udp_port: u16,
    settings: &Settings,
) -> WireGuardTunnelParams {
    let mut dns_servers = Vec::new();

    if settings.custom_dns.enabled {
        let v4 = settings.custom_dns.enabled_ipv4s();
        if !v4.is_empty() {
            dns_servers.extend(v4);
        } else {
            dns_servers.push(WG_IPV4_DNS.to_string());
        }

        if settings.ipv6 {
            let v6 = settings.custom_dns.enabled_ipv6s();
            if !v6.is_empty() {
                dns_servers.extend(v6);
            } else {
                dns_servers.push(WG_IPV6_DNS.to_string());
            }
        }
    } else {
        dns_servers.push(WG_IPV4_DNS.to_string());
        if settings.ipv6 {
            dns_servers.push(WG_IPV6_DNS.to_string());
        }
    }

    WireGuardTunnelParams {
        private_key: wg_private_key,
        peer_public_key: server_public_key,
        endpoint_ip: server_entry_ip,
        endpoint_port: udp_port,
        enable_ipv6: settings.ipv6,
        dns_servers,
    }
}

pub fn render_wireguard_config(params: &WireGuardTunnelParams) -> String {
    let addresses = if params.enable_ipv6 {
        format!("{WG_IPV4_ADDRESS}, {WG_IPV6_ADDRESS}")
    } else {
        WG_IPV4_ADDRESS.to_string()
    };

    let allowed_ips = if params.enable_ipv6 {
        format!("{WG_IPV4_ALLOWED_IP}, {WG_IPV6_ALLOWED_IP}")
    } else {
        WG_IPV4_ALLOWED_IP.to_string()
    };

    let dns_line = params.dns_servers.join(", ");

    format!(
        "[Interface]\n\
         PrivateKey = {priv_key}\n\
         Address = {addresses}\n\
         DNS = {dns_line}\n\
         \n\
         [Peer]\n\
         PublicKey = {pub_key}\n\
         AllowedIPs = {allowed_ips}\n\
         Endpoint = {ep_ip}:{ep_port}\n\
         PersistentKeepalive = 25\n",
        priv_key = params.private_key,
        addresses = addresses,
        dns_line = dns_line,
        pub_key = params.peer_public_key,
        allowed_ips = allowed_ips,
        ep_ip = params.endpoint_ip,
        ep_port = params.endpoint_port,
    )
}

pub fn write_wireguard_config(conf_path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = conf_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ProtonCliError::Tunnel(format!(
                "Failed creating tunnel config directory {}: {e}",
                parent.display()
            ))
        })?;
    }
    fs::write(conf_path, content).map_err(|e| {
        ProtonCliError::Tunnel(format!(
            "Failed writing WireGuard config {}: {e}",
            conf_path.display()
        ))
    })?;
    Ok(())
}
