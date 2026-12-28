use crate::api::models::{FEATURE_P2P, FEATURE_SECURE_CORE, FEATURE_TOR};
use crate::cli::{ConnectArgs, ReconnectArgs};
use crate::constants::PROGRAM_NAME;
use crate::controller::{Controller, PhysicalSelection};
use crate::country_codes::get_country_name_by_code;
use crate::error::{ProtonCliError, Result};

pub async fn cmd_connect(controller: &mut Controller, args: ConnectArgs) -> Result<()> {
    if let Some(gui) = controller.current_gui_tunnel() {
        return Err(ProtonCliError::Usage(format!(
            "Proton VPN desktop app is already connected via '{}' ({}). \
             Please disconnect it in the Proton VPN GUI before connecting with '{PROGRAM_NAME} connect'.",
            gui.adapter_name, gui.protocol
        )));
    }

    let mut requested_features: u32 = 0;
    if args.p2p {
        requested_features |= FEATURE_P2P;
    }
    if args.securecore {
        requested_features |= FEATURE_SECURE_CORE;
    }
    if args.tor {
        requested_features |= FEATURE_TOR;
    }

    if controller.is_logged_in() && controller.is_serverlist_expired() {
        println!("Server list is outdated, updating... This may take a moment.");
    }

    let server_opt = match controller
        .find_logical_server(
            args.server_name.as_deref(),
            args.country.as_deref(),
            args.city.as_deref(),
            requested_features,
            args.random,
        )
        .await
    {
        Ok(s) => s,
        Err(ProtonCliError::AuthenticationRequired) => {
            return Err(ProtonCliError::Usage(format!(
                "Authentication required. Please sign in with '{PROGRAM_NAME} signin' before connecting."
            )));
        }
        Err(ProtonCliError::ServerNotFound(msg)) => {
            if let Some(name) = &args.server_name {
                return Err(ProtonCliError::Usage(format!(
                    "Invalid server ID '{name}'. Please use a valid server ID from the server list."
                )));
            }
            if let Some(city) = &args.city {
                return Err(ProtonCliError::Usage(format!(
                    "City '{city}' not found or no servers available."
                )));
            }
            return Err(ProtonCliError::Usage(msg));
        }
        Err(ProtonCliError::InvalidCountryCode(c)) => {
            return Err(ProtonCliError::Usage(format!(
                "Invalid country code '{c}'. Please use a valid country code."
            )));
        }
        Err(ProtonCliError::InvalidCountryName(c)) => {
            return Err(ProtonCliError::Usage(format!(
                "Invalid country name '{c}'. Please use a valid country name."
            )));
        }
        Err(ProtonCliError::RequiresHigherTier) => {
            return Err(ProtonCliError::Usage(free_tier_limitation_message(
                args.server_name.as_deref(),
                args.city.as_deref(),
                args.country.as_deref(),
                requested_features,
                args.random,
            )));
        }
        Err(e) => return Err(e),
    };

    let Some(server) = server_opt else {
        return Err(ProtonCliError::Usage(
            "No servers found matching criteria. Try broadening your filters.".into(),
        ));
    };

    let conn = controller.connect(&server).await?;

    println!(
        "Connected to {} in {}. ",
        conn.server_name, conn.location_display
    );
    if let Some(ip) = &conn.server_ipv4 {
        println!("Your new IP address is {ip}.");
    }

    let settings = controller.load_settings()?;
    if settings.port_forwarding {
        if server.has_feature(FEATURE_P2P) {
            println!(
                "\nPort forwarding is active on this server.\n\
                 To get your forwarded port, run a NAT-PMP client (e.g. natpmpc) against 10.2.0.1.\n\
                 Guide: https://protonvpn.com/support/port-forwarding-manual-setup"
            );
        } else {
            println!(
                "\nNote: Port forwarding is enabled but this server does not support it.\n\
                 Connect to a P2P server to use port forwarding: {PROGRAM_NAME} connect --p2p"
            );
        }
    }

    Ok(())
}

pub async fn cmd_disconnect(controller: &mut Controller) -> Result<()> {
    if !controller.is_connection_active() {
        if let Some(gui) = controller.current_gui_tunnel() {
            println!(
                "No {PROGRAM_NAME} connection is active.\n\
                 The active VPN tunnel ('{}' / {}) is managed by the Proton VPN desktop app — \
                 please disconnect it from the GUI.",
                gui.adapter_name, gui.protocol
            );
            return Ok(());
        }
    }
    controller.disconnect().await?;
    println!("Disconnected.");
    Ok(())
}

pub async fn cmd_reconnect(controller: &mut Controller, args: ReconnectArgs) -> Result<()> {
    if controller.ensure_logged_in().is_err() {
        return Err(ProtonCliError::Usage(format!(
            "Authentication required. Please sign in with '{PROGRAM_NAME} signin' before connecting."
        )));
    }

    if let Some(gui) = controller.current_gui_tunnel() {
        return Err(ProtonCliError::Usage(format!(
            "Proton VPN desktop app is already connected via '{}' ({}). \
             Please disconnect it in the Proton VPN GUI before reconnecting with '{PROGRAM_NAME} reconnect'.",
            gui.adapter_name, gui.protocol
        )));
    }

    let Some(mut last) = controller.last_connected_record() else {
        return Err(ProtonCliError::Usage(format!(
            "No previous connection found. Use '{PROGRAM_NAME} connect' to connect first."
        )));
    };

    if controller.is_serverlist_expired() {
        println!("Server list is outdated, updating... This may take a moment.");
    }
    let server_list = controller.get_updated_server_list().await?;

    // Backfill exit_country / domain if an older last_server.json didn't store them
    if last.exit_country.is_empty() || last.domain.is_empty() {
        if let Ok(srv) = server_list.get_by_name(&last.server_name) {
            if last.exit_country.is_empty() {
                last.exit_country = srv.exit_country.clone();
            }
            if last.domain.is_empty() {
                if let Some(p) = srv.servers.iter().find(|p| p.is_enabled()) {
                    last.domain = p.domain.clone();
                    if last.label.is_empty() {
                        last.label = p.label.clone();
                    }
                }
            }
        }
    }

    if controller.is_connection_active() {
        println!("Disconnecting from {}...", last.server_name);
        controller.disconnect().await?;
    }

    let (target_server, selection) = if args.same_ip {
        let server = server_list.get_by_name(&last.server_name)?.clone();
        let display_ip = last
            .server_ipv4
            .as_deref()
            .or(last.exit_ip.as_deref())
            .unwrap_or("previous IP");
        let sel = match last.exit_ip.clone() {
            Some(ip) => PhysicalSelection::ExactExitIp(ip),
            None => PhysicalSelection::Random,
        };
        println!("Reconnecting to {} (same IP: {display_ip})...", server.name);
        (server, sel)
    } else if args.same_server {
        // Stay on the same physical server (same domain), switching to a different label/exit IP
        let current_srv = server_list.get_by_name(&last.server_name)?.clone();
        let has_multiple_physicals = current_srv
            .servers
            .iter()
            .filter(|p| p.is_enabled())
            .count()
            > 1;

        if has_multiple_physicals {
            let sel = match last.exit_ip.clone() {
                Some(ip) => PhysicalSelection::ExcludeExitIp(ip),
                None => PhysicalSelection::Random,
            };
            println!("Reconnecting to {} (different IP)...", current_srv.name);
            (current_srv, sel)
        } else if let Some(sibling) = controller
            .find_same_physical_server_different_ip(&last.server_name, &last.domain, &last.label)
            .await?
        {
            println!(
                "Reconnecting on same host ({}) -> {} (different IP)...",
                last.domain, sibling.name
            );
            (sibling, PhysicalSelection::Random)
        } else {
            println!(
                "Note: {} has no alternate IP available on {}; reconnecting to it.",
                current_srv.name, last.domain
            );
            (current_srv, PhysicalSelection::Random)
        }
    } else {
        // Default: reconnect in the same country (preferring a different physical server & subnet)
        if last.exit_country.is_empty() {
            return Err(ProtonCliError::Usage(format!(
                "Could not determine previous country. Run '{PROGRAM_NAME} connect' first."
            )));
        }
        let country_name = get_country_name_by_code(&last.exit_country);
        println!("Reconnecting in {country_name} ({})...", last.exit_country);

        let server = controller
            .find_fastest_in_country_preferring_other(
                &last.exit_country,
                &last.server_name,
                &last.domain,
            )
            .await?
            .ok_or_else(|| {
                ProtonCliError::Usage(format!(
                    "No available servers found in {country_name} ({}).",
                    last.exit_country
                ))
            })?;

        let sel = if server.name.eq_ignore_ascii_case(&last.server_name) {
            match last.exit_ip.clone() {
                Some(ip) => PhysicalSelection::ExcludeExitIp(ip),
                None => PhysicalSelection::Random,
            }
        } else {
            PhysicalSelection::Random
        };
        (server, sel)
    };

    let conn = controller
        .connect_with_selection(&target_server, selection)
        .await?;

    println!(
        "Connected to {} in {}. ",
        conn.server_name, conn.location_display
    );
    if let Some(ip) = &conn.server_ipv4 {
        println!("Your new IP address is {ip}.");
    }

    let settings = controller.load_settings()?;
    if settings.port_forwarding {
        if target_server.has_feature(FEATURE_P2P) {
            println!(
                "\nPort forwarding is active on this server.\n\
                 To get your forwarded port, run a NAT-PMP client (e.g. natpmpc) against 10.2.0.1.\n\
                 Guide: https://protonvpn.com/support/port-forwarding-manual-setup"
            );
        } else {
            println!(
                "\nNote: Port forwarding is enabled but this server does not support it.\n\
                 Connect to a P2P server to use port forwarding: {PROGRAM_NAME} connect --p2p"
            );
        }
    }

    Ok(())
}

pub async fn cmd_status(controller: &mut Controller) -> Result<()> {
    if let Some(conn) = controller.current_connection() {
        let mut load_pct: Option<i32> = None;
        let mut location = conn.location_display.clone();

        if controller.ensure_logged_in().is_ok() {
            if controller.is_serverlist_expired() {
                println!("Server list is outdated, updating... This may take a moment.");
            }
            if let Ok(list) = controller.get_updated_server_list().await {
                if let Ok(server) = list.get_by_name(&conn.server_name) {
                    load_pct = Some(server.load);
                    location = server.most_specific_location();
                }
            }
        }

        println!("Status: Connected");
        println!("Server: {} in {}", conn.server_name, location);
        if let Some(load) = load_pct {
            println!("Load: {load}%");
        }
        println!("Protocol: {}", conn.protocol);
    } else if let Some(gui) = controller.current_gui_tunnel() {
        let mut resolved_server: Option<(String, String, i32)> = None;
        let mut live_ip: Option<String> = None;

        if controller.ensure_logged_in().is_ok() {
            if let Some(loc) = controller.fetch_live_location().await {
                live_ip = Some(loc.ip.clone());
                if controller.is_serverlist_expired() {
                    println!("Server list is outdated, updating... This may take a moment.");
                }
                if let Ok(list) = controller.get_updated_server_list().await {
                    if let Some(server) = list.get_by_exit_ip(&loc.ip) {
                        resolved_server = Some((
                            server.name.clone(),
                            server.most_specific_location(),
                            server.load,
                        ));
                    }
                }
            }
        }

        println!("Status: Connected (Proton VPN GUI)");
        if let Some((name, loc_str, load)) = resolved_server {
            println!("Server: {name} in {loc_str}");
            println!("Load: {load}%");
        } else {
            println!(
                "Adapter: {} ({})",
                gui.adapter_name, gui.adapter_description
            );
        }
        if let Some(ip) = live_ip {
            println!("IP: {ip}");
        }
        println!("Protocol: {}", gui.protocol);
    } else {
        println!("Status: Disconnected");
    }

    Ok(())
}

pub fn cmd_servers() {
    println!(
        "To view detailed server information including specific server IDs, \
         visit:  https://account.proton.me/vpn/WireGuard"
    );
}

fn free_tier_limitation_message(
    server_name: Option<&str>,
    city: Option<&str>,
    country: Option<&str>,
    requested_features: u32,
    random: bool,
) -> String {
    if server_name.is_some() {
        return format!(
            "Server selection by ID is not available on the free plan. \
             Please use '{PROGRAM_NAME} connect' to connect to available free servers \
             or upgrade to access all servers."
        );
    }
    if country.is_some() || city.is_some() {
        return format!(
            "Location selection is not available on the free plan. \
             Please use '{PROGRAM_NAME} connect' to connect to available free servers \
             or upgrade to choose your location."
        );
    }
    let feat = if (requested_features & FEATURE_P2P) != 0 {
        Some("P2P")
    } else if (requested_features & FEATURE_SECURE_CORE) != 0 {
        Some("Secure Core")
    } else if (requested_features & FEATURE_TOR) != 0 {
        Some("Tor")
    } else {
        None
    };
    if let Some(name) = feat {
        return format!(
            "{name} servers are not available on the free plan. \
             Please use '{PROGRAM_NAME} connect' to connect to available free servers \
             or upgrade to access {name} servers."
        );
    }
    if random {
        return format!(
            "Random selection is not available on the free plan. \
             Please use '{PROGRAM_NAME} connect' to connect to available free servers."
        );
    }
    format!("This feature is not available on the free plan. Please use '{PROGRAM_NAME} connect'.")
}
