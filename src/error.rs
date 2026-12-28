use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtonCliError {
    #[error("Authentication required.")]
    AuthenticationRequired,

    #[error("Already signed in, please sign out first before changing accounts.")]
    SignoutRequired,

    #[error("Authentication failed. Please check your username and password and try again.")]
    AuthenticationFailed,

    #[error("Invalid two-factor authentication code. Please try again.")]
    Authentication2FAFailed,

    #[allow(dead_code)]
    #[error("Security key authentication failed. Please try again.")]
    SecurityKeyError(String),

    #[error("Human verification failed. Please try again.")]
    HumanVerificationFailed,

    #[error("Invalid country code '{0}'. Please use a valid country code.")]
    InvalidCountryCode(String),

    #[error("Invalid country name '{0}'. Please use a valid country name.")]
    InvalidCountryName(String),

    #[error("Server not found: {0}")]
    ServerNotFound(String),

    #[error("Requires higher subscription tier.")]
    RequiresHigherTier,

    #[error("Invalid DNS address '{0}'. Please provide a valid IPv4 or IPv6 address.")]
    InvalidDns(String),

    #[error("2FA Required: You are connected to the VPN, but all traffic is blocked.\nYou need to go to the authentication page provided by security and authenticate with your hardware key.\nAfter that, the traffic will be enabled.")]
    VpnConnection2FARequired,

    #[error("Another user or administrator turned on the kill switch, and it's blocking your connection.")]
    VpnConnectionKillSwitchOwned,

    #[error("Connection failed: {0}\nTry connecting to a different server or check your network settings.")]
    VpnConnectionFailed(String),

    #[error("{message}")]
    ApiError {
        http_code: u16,
        body_code: i64,
        message: String,
        details: Option<serde_json::Value>,
    },

    #[error("Error: Network connectivity issues detected. Please check your internet connection and try again.")]
    NetworkNotReachable(String),

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Tunnel error: {0}")]
    Tunnel(String),

    #[error("Local agent error: {0}")]
    LocalAgent(String),

    #[error("Usage error: {0}")]
    Usage(String),

    #[error("Abort!")]
    Aborted,
}

pub type Result<T> = std::result::Result<T, ProtonCliError>;
