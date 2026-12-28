use crate::cli::SigninArgs;
use crate::constants::PROGRAM_NAME;
use crate::controller::Controller;
use crate::error::{ProtonCliError, Result};
use std::io::{self, IsTerminal, Write};

pub async fn cmd_signin(controller: &mut Controller, args: SigninArgs) -> Result<()> {
    // Check already signed in before asking for password
    if let Some(s) = &controller.session {
        if s.is_logged_in_with_data() {
            return Err(ProtonCliError::SignoutRequired);
        }
    }

    let password = prompt_password("Password: ")?;

    let login_res = login_with_human_verification(controller, &args.username, &password).await;
    let twofa_required = match login_res {
        Ok(val) => val,
        Err(e) => {
            // If a partial session was created before failing HV, clean it up
            if controller.is_logged_in() {
                let _ = controller.logout().await;
            }
            return Err(e);
        }
    };

    if twofa_required {
        authenticate_2fa(controller, &args.username, args.totp).await?;
    } else if args.totp {
        println!("Ignoring --totp: this account has no two-factor authentication enabled.");
    }

    let name = controller
        .account_name()
        .unwrap_or(&args.username)
        .to_string();
    println!("Successfully signed in as '{name}'");
    Ok(())
}

async fn login_with_human_verification(
    controller: &mut Controller,
    username: &str,
    password: &str,
) -> Result<bool> {
    let mut outcome = controller.login(username, password, None).await?;

    while outcome.human_verification_required {
        let Some(hv) = outcome.human_verification else {
            return Err(ProtonCliError::HumanVerificationFailed);
        };

        if !io::stdin().is_terminal() {
            return Err(ProtonCliError::Usage(
                "To sign in, complete the verification in your browser. \
                 Run this command in an interactive terminal."
                    .into(),
            ));
        }

        println!(
            "To sign in, complete the verification in your browser:\n\n  {}\n",
            hv.url
        );
        wait_for_enter("Press Enter once you've completed it")?;

        if outcome.authenticated {
            outcome = controller.submit_human_verification(&hv).await?;
        } else {
            outcome = controller.login(username, password, Some(&hv)).await?;
        }
    }

    Ok(outcome.twofa_required)
}

async fn authenticate_2fa(
    controller: &mut Controller,
    username: &str,
    use_totp: bool,
) -> Result<()> {
    if !use_totp {
        // On Windows CLI, prompt for TOTP / recovery code (and inform if FIDO2 is configured)
        log::info!(
            "Proceeding with TOTP/recovery code 2FA (use '{PROGRAM_NAME} signin {username} --totp' explicitly)."
        );
    }

    loop {
        let code = prompt_password("2FA Token: ")?;
        if controller.submit_2fa_code(&code).await? {
            return Ok(());
        }
        println!("Invalid two-factor authentication code. Please try again.");
    }
}

pub async fn cmd_signout(controller: &mut Controller) -> Result<()> {
    let was_connected = controller.is_connection_active();
    controller.logout().await?;
    if was_connected {
        println!("VPN connection terminated and you've been successfully signed out.");
    } else {
        println!("You have been successfully signed out.");
    }
    Ok(())
}

pub fn cmd_info(controller: &Controller) -> Result<()> {
    let name = controller.account_name().unwrap_or("None");
    println!("Account: '{name}'");
    Ok(())
}

fn prompt_password(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).map_err(|_| ProtonCliError::Aborted)
}

fn wait_for_enter(prompt: &str) -> Result<()> {
    print!("{prompt}: ");
    io::stdout().flush().map_err(|_| ProtonCliError::Aborted)?;
    let mut line = String::new();
    let n = io::stdin()
        .read_line(&mut line)
        .map_err(|_| ProtonCliError::Aborted)?;
    if n == 0 {
        return Err(ProtonCliError::Aborted);
    }
    Ok(())
}
