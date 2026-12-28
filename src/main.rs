mod api;
mod cli;
mod commands;
mod constants;
mod controller;
mod country_codes;
mod crypto;
mod error;
mod local_agent;
mod storage;
mod table;
mod tunnel;

use clap::Parser;
use cli::{CitiesSubcommand, Cli, Commands, ConfigSubcommand, CountriesSubcommand};
use controller::Controller;
use error::ProtonCliError;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    // Support Linux Click's `-sc` multi-char short flag 1:1 (`protoncli connect -sc`)
    let raw_args: Vec<String> = std::env::args()
        .map(|arg| if arg == "-sc" { "--securecore".to_string() } else { arg })
        .collect();
    let cli = Cli::parse_from(raw_args);

    // Handle internal Windows SCM WireGuard tunnel service immediately (no GUI check/logging overhead)
    if let Commands::InternalTunnelService { conf_path } = cli.command {
        return match tunnel::wireguard_service::run_embedded_tunnel_service(&conf_path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    // Initialize logging (only show on console when -v / --verbose is set)
    let log_level = if cli.verbose { "info" } else { "off" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(log_level))
        .format_timestamp_secs()
        .init();

    let res = run(cli.command).await;
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(ProtonCliError::Usage(msg)) => {
            eprintln!("Error: {msg}");
            ExitCode::from(2)
        }
        Err(ProtonCliError::Aborted) => {
            eprintln!("Abort!");
            ExitCode::FAILURE
        }
        Err(ProtonCliError::NetworkNotReachable(detail)) => {
            log::error!("Network error: {detail}");
            println!(
                "Error: Network connectivity issues detected. \
                 Please check your internet connection and try again."
            );
            ExitCode::FAILURE
        }
        Err(ProtonCliError::ApiError { message, .. }) => {
            eprintln!("Error: {message}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Commands) -> error::Result<()> {
    // `servers` does not need controller initialization
    if matches!(command, Commands::Servers) {
        commands::server::cmd_servers();
        return Ok(());
    }

    let mut controller = Controller::create()?;

    match command {
        Commands::Signin(args) => commands::account::cmd_signin(&mut controller, args).await,
        Commands::Signout => commands::account::cmd_signout(&mut controller).await,
        Commands::Info => commands::account::cmd_info(&controller),
        Commands::Connect(args) => commands::server::cmd_connect(&mut controller, args).await,
        Commands::Disconnect => commands::server::cmd_disconnect(&mut controller).await,
        Commands::Reconnect(args) => commands::server::cmd_reconnect(&mut controller, args).await,
        Commands::Status => commands::server::cmd_status(&mut controller).await,
        Commands::Servers => {
            commands::server::cmd_servers();
            Ok(())
        }
        Commands::Countries(args) => match args.command {
            CountriesSubcommand::List => commands::location::cmd_countries_list(&mut controller).await,
        },
        Commands::Cities(args) => match args.command {
            CitiesSubcommand::List { country } => {
                commands::location::cmd_cities_list(&mut controller, &country).await
            }
        },
        Commands::Config(args) => match args.command {
            ConfigSubcommand::List => commands::config::cmd_config_list(&controller),
            ConfigSubcommand::Set(set_args) => {
                commands::config::cmd_config_set(&mut controller, set_args.setting).await
            }
        },
        Commands::InternalTunnelService { .. } => unreachable!(),
    }
}
