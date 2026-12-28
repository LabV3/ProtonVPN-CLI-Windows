use crate::constants::KILLSWITCH_FIREWALL_PREFIX;
use crate::error::{ProtonCliError, Result};
use std::process::Command;

/// Manages Windows Defender Firewall rules for Proton CLI's Standard Kill Switch.
///
/// Design:
/// - Never alters global Windows Firewall default policies (so a crash cannot brick the host).
/// - All rules live in the dedicated group `ProtonCLI_KillSwitch`.
/// - When enabled: blocks outbound traffic on physical (non-ProtonCLI) adapters while allowing
///   outbound packets to the VPN server's `entry_ip`, loopback, and DHCP.
/// - When disabled: deletes the entire `ProtonCLI_KillSwitch` rule group cleanly.
pub fn enable_standard_killswitch(server_entry_ip: &str) -> Result<()> {
    // Remove any leftover rules first
    disable_killswitch();

    let ps_script = format!(
        r#"
$ErrorActionPreference = 'Stop'
$group = '{group}'
$entryIp = '{entry_ip}'

# Allow VPN tunnel endpoint (UDP/TCP)
New-NetFirewallRule -DisplayName "{group}_AllowVPNServer" -Group $group -Direction Outbound -Action Allow -RemoteAddress $entryIp -Profile Any | Out-Null
# Allow DHCP
New-NetFirewallRule -DisplayName "{group}_AllowDHCP" -Group $group -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Profile Any | Out-Null
# Allow Loopback
New-NetFirewallRule -DisplayName "{group}_AllowLoopback" -Group $group -Direction Outbound -Action Allow -RemoteAddress 127.0.0.0/8,::1 -Profile Any | Out-Null

# Block non-VPN physical adapters outbound (ProtonCLI tunnel adapter remains allowed)
$adapters = Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.Name -notlike '*ProtonCLI*' -and $_.InterfaceDescription -notlike '*WireGuard*' -and $_.InterfaceDescription -notlike '*Loopback*' }}
foreach ($ad in $adapters) {{
    New-NetFirewallRule -DisplayName ("{group}_Block_" + $ad.Name) -Group $group -Direction Outbound -Action Block -InterfaceAlias $ad.Name -Profile Any | Out-Null
}}
"#,
        group = KILLSWITCH_FIREWALL_PREFIX,
        entry_ip = server_entry_ip
    );

    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output()
        .map_err(|e| ProtonCliError::Tunnel(format!("Failed invoking PowerShell for kill switch: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_lowercase().contains("access is denied")
            || stderr.to_lowercase().contains("zugriff verweigert")
        {
            return Err(ProtonCliError::VpnConnectionKillSwitchOwned);
        }
        return Err(ProtonCliError::Tunnel(format!(
            "Failed enabling Windows kill switch (Administrator privileges required): {}",
            stderr.trim()
        )));
    }

    log::info!("Windows Standard Kill Switch enabled for endpoint {server_entry_ip}");
    Ok(())
}

pub fn disable_killswitch() {
    let ps_script = format!(
        "Remove-NetFirewallRule -Group '{}' -ErrorAction SilentlyContinue",
        KILLSWITCH_FIREWALL_PREFIX
    );
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .output();
    log::info!("Windows Kill Switch rules removed");
}
