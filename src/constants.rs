pub const PROGRAM_NAME: &str = "protoncli";
pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Matches official Proton VPN Linux CLI API header format so Proton's API accepts requests.
pub const API_CORE_VERSION: &str = "7.0.0";
pub const API_BASE_URL: &str = "https://vpn-api.proton.me";

pub const PROTON_VPN_LOGO: &str = r#"  ____            _               __     ______  _   _
 |  _ \ _ __ ___ | |_ ___  _ __   \ \   / /  _ \| \ | |
 | |_) | '__/ _ \| __/ _ \| '_ \   \ \ / /| |_) |  \| |
 |  __/| | | (_) | || (_) | | | |   \ V / |  __/| |\  |
 |_|   |_|  \___/ \__\___/|_| |_|    \_/  |_|   |_| \_|"#;

/// Proton WireGuard tunnel static network parameters (identical to official client)
pub const WG_IPV4_ADDRESS: &str = "10.2.0.2/32";
pub const WG_IPV4_DNS: &str = "10.2.0.1";
pub const WG_IPV4_ALLOWED_IP: &str = "0.0.0.0/0";

pub const WG_IPV6_ADDRESS: &str = "2a07:b944::2:2/128";
pub const WG_IPV6_DNS: &str = "2a07:b944::2:1";
pub const WG_IPV6_ALLOWED_IP: &str = "::/0";

/// Local Agent endpoint inside the active WireGuard tunnel
pub const LOCAL_AGENT_ADDR: &str = "10.2.0.1:65432";

/// Windows WireGuard tunnel & service identifiers
pub const TUNNEL_NAME: &str = "ProtonCLI";
pub const WIREGUARD_SERVICE_NAME: &str = "WireGuardTunnel$ProtonCLI";

/// Windows Firewall Kill Switch rule group
pub const KILLSWITCH_FIREWALL_PREFIX: &str = "ProtonCLI_KillSwitch";

/// Refresh intervals (matching python-proton-vpn-api-core)
pub const LOGICALS_REFRESH_INTERVAL_SECS: i64 = 3 * 60 * 60; // 3 hours
pub const LOADS_REFRESH_INTERVAL_SECS: i64 = 15 * 60; // 15 minutes
pub const CLIENT_CONFIG_REFRESH_INTERVAL_SECS: i64 = 3 * 60 * 60; // 3 hours
pub const LOCATION_REFRESH_INTERVAL_SECS: i64 = 15 * 60; // 15 minutes
pub const CERT_DURATION_MINUTES: u64 = 24 * 60; // 1440 min (1 day)
pub const UNIX_EPOCH_HTTP: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
