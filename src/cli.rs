use crate::constants::{CLI_VERSION, PROGRAM_NAME, PROTON_VPN_LOGO};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

pub fn root_about() -> String {
    format!(
        "{PROTON_VPN_LOGO} {CLI_VERSION}\n\nProton VPN command-line interface for Windows."
    )
}

pub fn root_after_help() -> String {
    format!(
        "Examples:\n\
         \x20 {p} signin                      # Sign in\n\
         \x20 {p} connect                     # Connect to fastest server\n\
         \x20 {p} connect --country US        # Connect to US\n\
         \x20 {p} config list                 # View settings\n\
         \x20 {p} disconnect                  # Disconnect\n\n\
         Quick Start:\n\
         \x20 1. Sign in:    {p} signin\n\
         \x20 2. Connect:    {p} connect\n\
         \x20 3. Disconnect: {p} disconnect\n\n\
         Get Command Help:\n\
         \x20 {p} [command] --help\n\n\
         Documentation:\n\
         \x20 https://protonvpn.com/support/linux-cli\n\n\
         Support:\n\
         \x20 https://protonvpn.com/support-form\n\
         \x20 support@protonvpn.com",
        p = PROGRAM_NAME
    )
}

#[derive(Parser, Debug)]
#[command(
    name = PROGRAM_NAME,
    version = CLI_VERSION,
    about = root_about(),
    after_long_help = root_after_help(),
    after_help = root_after_help(),
    arg_required_else_help = true
)]
pub struct Cli {
    /// Show detailed output during command execution
    #[arg(short = 'v', long = "verbose", global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Sign in to Proton VPN with your credentials.
    #[command(after_help = format!("Examples:\n  {PROGRAM_NAME} signin user@proton.me"))]
    Signin(SigninArgs),

    /// Sign out from Proton VPN and clear local credentials.
    #[command(after_help = format!(
        "Examples:\n  {PROGRAM_NAME} signout\n\nTo sign in again:\n  {PROGRAM_NAME} signin"
    ))]
    Signout,

    /// Display your Proton VPN account information.
    Info,

    /// Connect to Proton VPN server.
    #[command(after_help = format!(
        "Examples:\n\
         \x20 # Quick connection\n\
         \x20 {p} connect                     # Fastest server globally\n\n\
         \x20 # Location selection\n\
         \x20 {p} connect --country US        # Fastest in United States\n\
         \x20 {p} connect --city \"New York\"   # Fastest in New York\n\
         \x20 {p} connect IT#23               # Specific server\n\n\
         \x20 # Feature-based selection\n\
         \x20 {p} connect --p2p               # Fastest P2P server\n\
         \x20 {p} connect --country IT --p2p  # Fastest P2P in Italy\n\n\
         \x20 # Extra secure connections\n\
         \x20 {p} connect --securecore        # Secure Core routing\n\
         \x20 {p} connect --tor               # Tor over VPN",
        p = PROGRAM_NAME
    ))]
    Connect(ConnectArgs),

    /// Disconnect from current VPN server.
    #[command(
        long_about = "Disconnect from current VPN server.\n\nThis command will:\n  - Terminate active VPN connection\n  - Restore original network configuration",
        after_help = format!(
            "Examples:\n  {PROGRAM_NAME} disconnect\n\nCheck connection status:\n  {PROGRAM_NAME} status"
        )
    )]
    Disconnect,

    /// Reconnect to the same country, same server (new IP), or exact same IP.
    #[command(
        long_about = "Reconnect to Proton VPN based on your last connection.\n\nBy default, reconnects to the fastest available server in the same country.\nUse -s/--same-server to stay on the same server with a different IP, or -i/--same-ip to reconnect to the exact same IP.",
        after_help = format!(
            "Examples:\n  {p} reconnect               # Reconnect in the same country\n  {p} reconnect --same-server # Same server, different IP (-s)\n  {p} reconnect --same-ip     # Exact same server & IP (-i)",
            p = PROGRAM_NAME
        )
    )]
    Reconnect(ReconnectArgs),

    /// Show current VPN connection status.
    #[command(
        long_about = "Show current VPN connection status.\n\nDisplays:\n  - Connection status (Connected/Disconnected)\n  - Server name and location (if connected)\n  - Server load percentage (if connected)\n  - Connection protocol (if connected)",
        after_help = format!("Examples:\n  {PROGRAM_NAME} status")
    )]
    Status,

    /// View available servers. Prints the link to the full server list on protonvpn.com.
    Servers,

    /// Discover all countries where Proton VPN servers are available.
    #[command(after_help = format!(
        "Output:\n  Displays country names with their two-letter codes.\n\n\
         Examples:\n  {p} countries list\n\n\
         Connect to a country:\n  {p} connect --country <CODE>\n\n\
         Explore cities in a country:\n  {p} cities list <COUNTRY>",
        p = PROGRAM_NAME
    ))]
    Countries(CountriesArgs),

    /// Discover cities where servers are available in a specific country.
    #[command(after_help = format!(
        "Country Format:\n  Two-letter code: US, GB, DE\n  Full name: \"United States\", \"Germany\" (use quotes for multi-word)\n\n\
         Examples:\n  {p} cities list US               # Cities in US (direct argument)\n  {p} cities list \"United States\"  # Full country name\n\n\
         Connect to a city:\n  {p} connect --city <CITY>\n\n\
         To see available countries:\n  {p} countries list",
        p = PROGRAM_NAME
    ))]
    Cities(CitiesArgs),

    /// Configure Proton VPN settings.
    #[command(after_help = format!(
        "Examples:\n\
         \x20 {p} config list\n\
         \x20 {p} config set netshield malware-ads-trackers\n\
         \x20 {p} config set kill-switch standard\n\
         \x20 {p} config set ipv6 on\n\n\
         Available Settings:\n\
         \x20 netshield              Ad-blocking and malware protection\n\
         \x20 kill-switch            Block internet if VPN drops\n\
         \x20 port-forwarding        Enable port forwarding for P2P\n\
         \x20 custom-dns             Use custom DNS servers\n\
         \x20 vpn-accelerator        Performance optimization\n\
         \x20 moderate-nat           NAT type for gaming/P2P\n\
         \x20 ipv6                   IPv6 support\n\
         \x20 anonymous-crash-reports Anonymous crash reporting\n\n\
         For setting-specific help:\n\
         \x20 {p} config set <setting> --help",
        p = PROGRAM_NAME
    ))]
    Config(ConfigArgs),

    /// Internal Windows WireGuard tunnel service entrypoint (invoked by Windows SCM)
    #[command(name = "_tunnel-service", hide = true)]
    InternalTunnelService {
        /// Path to the WireGuard .conf file
        conf_path: PathBuf,
    },
}

#[derive(Args, Debug)]
pub struct SigninArgs {
    /// Proton account username
    #[arg(value_name = "USERNAME")]
    pub username: String,

    /// Use an authenticator app or recovery code instead of a security key.
    #[arg(long = "totp")]
    pub totp: bool,
}

#[derive(Args, Debug)]
pub struct ConnectArgs {
    /// Connect to specific server by ID (e.g., IT#23)
    #[arg(value_name = "SERVER_NAME")]
    pub server_name: Option<String>,

    /// Connect to fastest server in specified country. Country code (US, GB, DE) or full name ("United States")
    #[arg(long = "country")]
    pub country: Option<String>,

    /// Connect to fastest server in specified city. City name (use quotes for multi-word: "New York")
    #[arg(long = "city")]
    pub city: Option<String>,

    /// Connect to fastest P2P-optimized server
    #[arg(long = "p2p")]
    pub p2p: bool,

    /// Connect to fastest Secure Core server
    #[arg(short = 's', long = "securecore", alias = "sc")]
    pub securecore: bool,

    /// Connect to fastest Tor server
    #[arg(long = "tor")]
    pub tor: bool,

    /// Connect to random available server
    #[arg(long = "random")]
    pub random: bool,
}

#[derive(Args, Debug)]
pub struct ReconnectArgs {
    /// Reconnect to the same server with a different IP
    #[arg(short = 's', long = "same-server", conflicts_with = "same_ip")]
    pub same_server: bool,

    /// Reconnect to the exact same server and IP
    #[arg(short = 'i', long = "same-ip", conflicts_with = "same_server")]
    pub same_ip: bool,
}

#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct CountriesArgs {
    #[command(subcommand)]
    pub command: CountriesSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum CountriesSubcommand {
    /// List all countries where Proton VPN servers are available.
    List,
}

#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct CitiesArgs {
    #[command(subcommand)]
    pub command: CitiesSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum CitiesSubcommand {
    /// Shows a list of cities where servers are available in a specific country.
    List {
        /// Country code (US, GB, DE) or full name ("United States")
        #[arg(value_name = "COUNTRY")]
        country: String,
    },
}

#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    /// Show current configuration for all settings.
    List,

    /// Change a specific setting.
    Set(ConfigSetArgs),
}

#[derive(Args, Debug)]
#[command(arg_required_else_help = true)]
pub struct ConfigSetArgs {
    #[command(subcommand)]
    pub setting: ConfigSetCommand,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToggleArg {
    Off,
    On,
}

impl ToggleArg {
    pub fn as_bool(self) -> bool {
        matches!(self, Self::On)
    }

    pub fn human_str(self) -> &'static str {
        match self {
            Self::Off => "disabled",
            Self::On => "enabled",
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitchArg {
    Off,
    Standard,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetshieldArg {
    Off,
    #[value(name = "malware-only")]
    MalwareOnly,
    #[value(name = "malware-ads-trackers")]
    MalwareAdsTrackers,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSetCommand {
    /// Configure NetShield ad-blocking and malware protection.
    #[command(
        name = "netshield",
        after_help = format!(
            "Values:\n\
             \x20 off                   NetShield disabled\n\
             \x20 malware-only          Block malware domains\n\
             \x20 malware-ads-trackers  Block malware, ads, and trackers (recommended)\n\n\
             Examples:\n\
             \x20 {p} config set netshield off\n\
             \x20 {p} config set netshield malware-only\n\
             \x20 {p} config set netshield malware-ads-trackers",
            p = PROGRAM_NAME
        )
    )]
    Netshield {
        #[arg(value_enum, ignore_case = true)]
        mode: NetshieldArg,
    },

    /// Configure Kill Switch to block internet if VPN connection drops.
    #[command(
        name = "kill-switch",
        after_help = format!(
            "Values:\n\
             \x20 off       Disable Kill Switch (internet always accessible)\n\
             \x20 standard  Block internet only while VPN is active\n\n\
             Examples:\n\
             \x20 {p} config set kill-switch off\n\
             \x20 {p} config set kill-switch standard",
            p = PROGRAM_NAME
        )
    )]
    KillSwitch {
        #[arg(value_enum, ignore_case = true)]
        mode: KillSwitchArg,
    },

    /// Enable or disable port forwarding for P2P applications.
    #[command(
        name = "port-forwarding",
        after_help = format!(
            "Values:\n  off  Disable port forwarding\n  on   Enable port forwarding\n\n\
             Examples:\n  {p} config set port-forwarding on\n  {p} config set port-forwarding off",
            p = PROGRAM_NAME
        )
    )]
    PortForwarding {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,
    },

    /// Configure custom DNS servers.
    #[command(
        name = "custom-dns",
        after_help = format!(
            "Values:\n  off  Disable custom DNS (use Proton's DNS)\n  on   Enable custom DNS with specified servers\n\n\
             Examples:\n\
             \x20 {p} config set custom-dns on --dns 1.1.1.1,8.8.8.8\n\
             \x20 {p} config set custom-dns on --dns 2606:4700:4700::1111\n\
             \x20 {p} config set custom-dns off",
            p = PROGRAM_NAME
        )
    )]
    CustomDns {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,

        /// Comma-separated DNS server IPs (IPv4 or IPv6)
        #[arg(long = "dns")]
        dns: Option<String>,
    },

    /// Enable or disable VPN Accelerator for improved connection speeds.
    #[command(
        name = "vpn-accelerator",
        after_help = format!(
            "Values:\n  off  Disable VPN Accelerator\n  on   Enable VPN Accelerator (recommended)\n\n\
             Examples:\n  {p} config set vpn-accelerator on\n  {p} config set vpn-accelerator off",
            p = PROGRAM_NAME
        )
    )]
    VpnAccelerator {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,
    },

    /// Enable or disable Moderate NAT for improved gaming and P2P performance.
    #[command(
        name = "moderate-nat",
        after_help = format!(
            "Values:\n  off  Disable Moderate NAT (Strict NAT)\n  on   Enable Moderate NAT\n\n\
             Examples:\n  {p} config set moderate-nat on\n  {p} config set moderate-nat off",
            p = PROGRAM_NAME
        )
    )]
    ModerateNat {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,
    },

    /// Enable or disable IPv6 support.
    #[command(
        name = "ipv6",
        after_help = format!(
            "Values:\n  off  Disable IPv6 (default)\n  on   Enable IPv6\n\n\
             Examples:\n  {p} config set ipv6 on\n  {p} config set ipv6 off",
            p = PROGRAM_NAME
        )
    )]
    Ipv6 {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,
    },

    /// Enable or disable anonymous crash reports.
    #[command(
        name = "anonymous-crash-reports",
        after_help = format!(
            "Values:\n  off  Disable crash reporting\n  on   Enable anonymous crash reporting\n\n\
             Examples:\n  {p} config set anonymous-crash-reports on\n  {p} config set anonymous-crash-reports off",
            p = PROGRAM_NAME
        )
    )]
    AnonymousCrashReports {
        #[arg(value_enum, ignore_case = true)]
        state: ToggleArg,
    },
}
