use crate::api::models::format_displayable_features;
use crate::constants::PROGRAM_NAME;
use crate::controller::Controller;
use crate::error::{ProtonCliError, Result};
use crate::table::format_simple_table;

pub async fn cmd_countries_list(controller: &mut Controller) -> Result<()> {
    if controller.is_logged_in() && controller.is_serverlist_expired() {
        println!("Server list is outdated, updating... This may take a moment.");
    }

    let countries = match controller.get_all_countries().await {
        Ok(c) => c,
        Err(ProtonCliError::AuthenticationRequired) => {
            return Err(ProtonCliError::Usage(format!(
                "Authentication required to view complete country list. \
                 Please sign in with '{PROGRAM_NAME} signin'"
            )));
        }
        Err(e) => return Err(e),
    };

    let rows: Vec<Vec<String>> = countries
        .iter()
        .map(|c| vec![c.name.clone(), c.code.to_uppercase()])
        .collect();

    println!("{}", format_simple_table(&["Country", "Code"], &rows));
    Ok(())
}

pub async fn cmd_cities_list(controller: &mut Controller, country: &str) -> Result<()> {
    if controller.is_logged_in() && controller.is_serverlist_expired() {
        println!("Server list is outdated, updating... This may take a moment.");
    }

    let all_countries = match controller.get_all_countries().await {
        Ok(c) => c,
        Err(ProtonCliError::AuthenticationRequired) => {
            return Err(ProtonCliError::Usage(format!(
                "Authentication required to view cities. \
                 Please sign in with '{PROGRAM_NAME} signin'"
            )));
        }
        Err(e) => return Err(e),
    };

    let country_code = match controller.validate_country_input(country) {
        Ok(cc) => cc,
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
        Err(e) => return Err(e),
    };

    let Some(requested) = all_countries
        .iter()
        .find(|c| c.code.eq_ignore_ascii_case(&country_code))
    else {
        return Err(ProtonCliError::Usage(format!(
            "Country '{country}' not found. \
             Use '{PROGRAM_NAME} countries list' to see available options."
        )));
    };

    let rows: Vec<Vec<String>> = requested
        .cities
        .iter()
        .map(|city| vec![city.name.clone(), format_displayable_features(city.features)])
        .collect();

    let table = format_simple_table(&["City", "Features"], &rows);
    println!("\nCities in {}:\n{table}\n", requested.name);
    Ok(())
}
