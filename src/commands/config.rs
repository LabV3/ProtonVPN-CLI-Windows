use crate::cli::{ConfigSetCommand, KillSwitchArg, NetshieldArg};
use crate::constants::PROGRAM_NAME;
use crate::controller::Controller;
use crate::error::{ProtonCliError, Result};
use crate::storage::settings::{parse_dns_ips, CustomDns, KillSwitchState, NetShield};
use crate::table::format_simple_table;

fn auth_required_err(action: &str) -> ProtonCliError {
    ProtonCliError::Usage(format!(
        "Authentication required to {action} feature status. \
         Please sign in with '{PROGRAM_NAME} signin'"
    ))
}

fn higher_tier_err(feature_name: &str) -> ProtonCliError {
    ProtonCliError::Usage(format!(
        "{feature_name} feature is not available on your current subscription plan. \
         Please upgrade to access this feature."
    ))
}

fn toggle_str(v: bool) -> String {
    if v { "on" } else { "off" }.to_string()
}

fn print_success(name: &str, value_str: &str, requires_restart: bool, is_active: bool) {
    let mut msg = format!("{name} has been set to {value_str}");
    if requires_restart && is_active {
        msg.push_str(", please establish a new VPN connection for changes to take effect.");
    }
    println!("{msg}");
}

pub fn cmd_config_list(controller: &Controller) -> Result<()> {
    if controller.ensure_logged_in().is_err() {
        return Err(auth_required_err("view"));
    }

    let settings = controller.load_settings()?;
    let free = controller.user_on_free_tier();

    let display_paid = |val: String| -> String {
        if free {
            "Upgrade to enable".to_string()
        } else {
            val
        }
    };

    let rows = vec![
        vec![
            "netshield".into(),
            display_paid(settings.netshield.to_cli_str().to_string()),
        ],
        vec![
            "kill-switch".into(),
            settings.killswitch.to_cli_str().to_string(),
        ],
        vec![
            "port-forwarding".into(),
            display_paid(toggle_str(settings.port_forwarding)),
        ],
        vec![
            "custom-dns".into(),
            display_paid(settings.custom_dns.to_cli_display()),
        ],
        vec![
            "vpn-accelerator".into(),
            display_paid(toggle_str(settings.vpn_accelerator)),
        ],
        vec![
            "moderate-nat".into(),
            display_paid(toggle_str(settings.moderate_nat)),
        ],
        vec!["ipv6".into(), toggle_str(settings.ipv6)],
        vec![
            "anonymous-crash-reports".into(),
            toggle_str(settings.anonymous_crash_reports),
        ],
    ];

    let table = format_simple_table(&["Setting", "Value"], &rows);
    println!("\nCurrent configuration\n{table}\n");

    if free {
        println!(
            "To upgrade to VPN Plus visit: https://account.protonvpn.com/pricing\n\
             After upgrading online:\n\
             \x20   Sign out and sign in again to activate your new plan:\n\
             \x20   {PROGRAM_NAME} signout && {PROGRAM_NAME} signin"
        );
    } else {
        println!(
            "Use '{PROGRAM_NAME} config set <setting> <value>' to change settings.\n\
             Use '{PROGRAM_NAME} config set <setting> --help' for available values."
        );
    }

    Ok(())
}

pub async fn cmd_config_set(controller: &mut Controller, cmd: ConfigSetCommand) -> Result<()> {
    if controller.ensure_logged_in().is_err() {
        return Err(auth_required_err("set"));
    }

    let is_active = controller.is_connection_active();
    let free = controller.user_on_free_tier();
    let mut settings = controller.load_settings()?;

    match cmd {
        ConfigSetCommand::Netshield { mode } => {
            if free {
                return Err(higher_tier_err("NetShield"));
            }
            let val = match mode {
                NetshieldArg::Off => NetShield::NoBlock,
                NetshieldArg::MalwareOnly => NetShield::BlockMaliciousUrl,
                NetshieldArg::MalwareAdsTrackers => NetShield::BlockAdsAndTracking,
            };
            settings.set_netshield(val);
            controller.save_settings(&settings).await?;
            print_success("NetShield", &format!("'{}'", val.to_human_str()), false, is_active);
        }

        ConfigSetCommand::KillSwitch { mode } => {
            if is_active {
                return Err(ProtonCliError::Usage(format!(
                    "Disconnect before changing Kill Switch. Run '{PROGRAM_NAME} disconnect' first."
                )));
            }
            let val = match mode {
                KillSwitchArg::Off => KillSwitchState::Off,
                KillSwitchArg::Standard => KillSwitchState::On,
            };
            settings.set_killswitch(val);
            controller.save_settings(&settings).await?;
            print_success("Kill switch", val.to_human_str(), false, false);
        }

        ConfigSetCommand::PortForwarding { state } => {
            if free {
                return Err(higher_tier_err("Port forwarding"));
            }
            let enabled = state.as_bool();
            settings.set_port_forwarding(enabled);
            controller.save_settings(&settings).await?;
            print_success("Port forwarding", state.human_str(), false, is_active);
            if enabled {
                println!(
                    "When connected to a P2P server, the VPN will request a forwarded port.\n\
                     To receive and maintain your port, follow the setup guide:\n\
                     https://protonvpn.com/support/port-forwarding-manual-setup"
                );
            }
        }

        ConfigSetCommand::CustomDns { state, dns } => {
            if free {
                return Err(higher_tier_err("Custom DNS"));
            }
            let enabled = state.as_bool();
            let raw_list: Vec<String> = dns
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let parsed_ips = if enabled {
                if raw_list.is_empty() {
                    return Err(ProtonCliError::Usage(
                        "When enabling Custom DNS feature you must provide a list of comma separated DNS's."
                            .into(),
                    ));
                }
                parse_dns_ips(&raw_list).map_err(|e| ProtonCliError::Usage(e.to_string()))?
            } else {
                vec![]
            };

            settings.set_custom_dns(CustomDns {
                enabled,
                ip_list: parsed_ips,
            });
            controller.save_settings(&settings).await?;
            print_success("Custom DNS", state.human_str(), true, is_active);
        }

        ConfigSetCommand::VpnAccelerator { state } => {
            if free {
                return Err(higher_tier_err("VPN Accelerator"));
            }
            settings.set_vpn_accelerator(state.as_bool());
            controller.save_settings(&settings).await?;
            print_success("VPN Accelerator", state.human_str(), false, is_active);
        }

        ConfigSetCommand::ModerateNat { state } => {
            if free {
                return Err(higher_tier_err("Moderate NAT"));
            }
            settings.set_moderate_nat(state.as_bool());
            controller.save_settings(&settings).await?;
            print_success("Moderate NAT", state.human_str(), false, is_active);
        }

        ConfigSetCommand::Ipv6 { state } => {
            settings.set_ipv6(state.as_bool());
            controller.save_settings(&settings).await?;
            print_success("IPv6", state.human_str(), true, is_active);
        }

        ConfigSetCommand::AnonymousCrashReports { state } => {
            settings.set_anonymous_crash_reports(state.as_bool());
            controller.save_settings(&settings).await?;
            print_success(
                "Anonymous crash reports",
                state.human_str(),
                false,
                is_active,
            );
        }
    }

    Ok(())
}
