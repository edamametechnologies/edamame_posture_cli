//! Who is asked for the names of the network addresses the capture sees: the
//! start flag, its key in the service configuration, and what the daemon says
//! of it at start.
//!
//! The setting is the core's: it keeps the choice and the capture follows it.
//! Here a start command's choice is handed to the daemon, which makes it
//! before a capture starts.

use clap::{Arg, ArgMatches};
use edamame_core::api::api_flodbadd::{get_name_lookup, set_name_lookup};
use tracing::{error, info, warn};

/// Its key in the service configuration, and the name of the argument.
pub const KEY: &str = "name_lookup";
/// How a start command hands its choice to the daemon it starts, or becomes.
const HANDED_OVER: &str = "EDAMAME_NAME_LOOKUP";
const LOOKUPS: [&str; 3] = ["public", "system", "none"];

const HELP: &str = "Who is asked for the names of the network addresses the capture sees, when no TLS handshake or DNS answer named them: public (Google, Cloudflare and Quad9), system (this computer's own DNS servers, and no other) or none (nobody: such an address has no name, so expect more alerts to check, and a rule that names a host does not match it). Without this flag the stored setting is left as it is (public on a new install)";

/// The flag of every start command.
pub fn start_arg() -> Arg {
    Arg::new(KEY)
        .long("name-lookup")
        .value_name("WHO")
        .help(HELP)
        .value_parser(LOOKUPS)
}

/// The value the service configuration gives: empty is "not set", letter case
/// and surrounding blanks do not count.
pub fn from_conf(value: &str) -> Result<Option<String>, String> {
    let lookup = value.trim().to_lowercase();
    if lookup.is_empty() {
        Ok(None)
    } else if LOOKUPS.contains(&lookup.as_str()) {
        Ok(Some(lookup))
    } else {
        Err(format!(
            "{} '{}' is not one of {}",
            KEY,
            value.trim(),
            LOOKUPS.join(", ")
        ))
    }
}

/// What a start command asks for; `None` when it asks for nothing.
pub fn asked(matches: &ArgMatches) -> Option<String> {
    matches.get_one::<String>(KEY).cloned()
}

/// Hand the choice over. Nothing chosen removes the variable, so that a
/// daemon never takes a choice from one its caller happened to hold.
pub fn hand_over(asked: Option<&str>) {
    match asked {
        Some(lookup) => std::env::set_var(HANDED_OVER, lookup),
        None => std::env::remove_var(HANDED_OVER),
    }
}

/// The daemon's side of [`hand_over`]: read once, then gone from the
/// environment. A value that is not a choice is an error, not a choice less:
/// the services the operator meant to stop asking would go on being asked.
fn take_over() -> Result<Option<String>, String> {
    let value = std::env::var(HANDED_OVER).unwrap_or_default();
    std::env::remove_var(HANDED_OVER);
    from_conf(&value)
}

/// Make the choice this start asked for, before a capture starts. The reason
/// when it was not made: the organization decides otherwise, or the choice
/// cannot be saved.
fn apply(set: impl Fn(String) -> String) -> Result<(), String> {
    let Some(lookup) = take_over()? else {
        return Ok(());
    };
    match refusal(&set(lookup.clone())) {
        None => Ok(()),
        Some(reason) => Err(format!(
            "--name-lookup {} was not applied: {}. Nothing was started. Drop the flag ({}: \"\" in the service configuration), or have the organization change its policy when it holds the setting",
            lookup, reason, KEY
        )),
    }
}

/// Why the core refused (`{"success": false, "error": ...}`), `None` when it
/// did not.
fn refusal(reply: &str) -> Option<String> {
    let reply: serde_json::Value = serde_json::from_str(reply).unwrap_or_default();
    if reply["success"] == true {
        return None;
    }
    let reason = reply["error"].as_str().unwrap_or("no answer");
    Some(reason.to_string())
}

/// In the daemon, before it starts anything: a choice that cannot be made
/// ends it, never a daemon that asks services it was told not to ask.
pub fn apply_or_exit() {
    if let Err(reason) = apply(set_name_lookup) {
        error!("{}", reason);
        eprintln!("{}", reason);
        crate::exit_process(crate::ERROR_CODE_PARAM);
    }
}

/// Say in the daemon's log who its capture asks.
pub fn log_who_is_asked() {
    let (warning, line) = who_is_asked(&get_name_lookup());
    if warning {
        warn!("{}", line);
    } else {
        info!("{}", line);
    }
}

fn who_is_asked(status: &str) -> (bool, String) {
    let status: serde_json::Value = serde_json::from_str(status).unwrap_or_default();
    let by = if status["managed"] == true {
        " (set by the organization)"
    } else {
        ""
    };
    let nobody =
        "nobody is asked, and an address that no TLS handshake or DNS answer named has no name";
    let error = status["system_error"].as_str().unwrap_or_default();
    let (warning, who) = if status["choice_unreadable"] == true {
        (
            true,
            format!("the stored setting cannot be read: {nobody}. --name-lookup sets it again"),
        )
    } else {
        match status["lookup"].as_str() {
            Some("public") => (false, "asked of Google, Cloudflare and Quad9".to_string()),
            Some("system") if error.is_empty() => (
                false,
                "asked of this computer's own DNS servers only".to_string(),
            ),
            Some("system") => (
                true,
                format!("this computer's own DNS servers cannot be read ({error}): {nobody}"),
            ),
            Some("none") => (false, nobody.to_string()),
            _ => (true, "the setting was not answered".to_string()),
        }
    };
    (
        warning,
        format!("Names of network addresses{}: {}", by, who),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Every start command takes the flag with its three values, and asks for
    /// nothing without it.
    #[test]
    fn a_start_command_asks_for_one_of_the_three() {
        let connected = ["--user", "u", "--domain", "example.com", "--pin", "123456"];
        for (command, account) in [
            ("background-start", connected.as_slice()),
            ("foreground-start", connected.as_slice()),
            ("background-start-disconnected", &[]),
        ] {
            let asked_by = |flags: &[&str]| {
                let line = [&["edamame_posture", command][..], account, flags].concat();
                crate::cli::build_cli()
                    .try_get_matches_from(line)
                    .map(|matches| asked(matches.subcommand().expect("a command").1))
            };
            assert_eq!(asked_by(&[]).unwrap(), None);
            for lookup in LOOKUPS {
                assert_eq!(
                    asked_by(&["--name-lookup", lookup]).unwrap().as_deref(),
                    Some(lookup)
                );
            }
            assert!(asked_by(&["--name-lookup", "quad9"]).is_err());
            assert!(asked_by(&["--name-lookup"]).is_err());
        }
    }

    /// The values are the setting's own: none is missing here and none is
    /// refused there.
    #[test]
    fn the_flags_values_are_the_settings() {
        let known = flodbadd::name_lookup::NameLookup::ALL.map(|lookup| lookup.as_str());
        assert_eq!(LOOKUPS, known);
    }

    #[test]
    fn the_configuration_key_takes_the_same_values() {
        assert_eq!(from_conf(""), Ok(None));
        assert_eq!(from_conf("  "), Ok(None));
        assert_eq!(from_conf(" System "), Ok(Some("system".to_string())));
        assert_eq!(
            from_conf("off"),
            Err("name_lookup 'off' is not one of public, system, none".to_string())
        );
    }

    /// The daemon makes the choice handed over, once; without one it leaves
    /// the setting alone, and one it could not make is an error.
    #[test]
    #[serial_test::serial(process_env)]
    fn the_daemon_makes_the_choice_or_says_why_not() {
        let made = RefCell::new(Vec::new());
        let set = |lookup: String| {
            made.borrow_mut().push(lookup);
            r#"{"success": true}"#.to_string()
        };
        hand_over(Some("none"));
        assert_eq!(apply(set), Ok(()));
        assert_eq!(*made.borrow(), ["none"]);
        assert!(std::env::var(HANDED_OVER).is_err(), "read once");
        assert_eq!(apply(set), Ok(()));
        assert_eq!(made.borrow().len(), 1, "nothing asked, nothing set");

        std::env::set_var(HANDED_OVER, "public");
        hand_over(None);
        assert_eq!(apply(set), Ok(()));
        assert_eq!(made.borrow().len(), 1, "a caller's variable is no choice");

        std::env::set_var(HANDED_OVER, "nobody");
        assert!(apply(set).unwrap_err().contains("'nobody' is not one of"));
        assert_eq!(made.borrow().len(), 1);

        hand_over(Some("system"));
        let refused = |_| r#"{"success": false, "error": "managed: locked"}"#.to_string();
        let reason = apply(refused).unwrap_err();
        assert!(reason.contains("--name-lookup system was not applied: managed: locked"));
        hand_over(Some("system"));
        assert!(apply(|_| String::new()).unwrap_err().contains("no answer"));
    }

    #[test]
    fn the_log_says_who_is_asked() {
        let says = |status: &str| who_is_asked(status);
        let (warning, public) = says(r#"{"lookup": "public"}"#);
        assert!(!warning && public.contains("Google, Cloudflare and Quad9"));
        let (warning, system) = says(r#"{"lookup": "system", "system_error": ""}"#);
        assert!(!warning && system.contains("own DNS servers only"));
        let (warning, none) = says(r#"{"lookup": "none", "managed": true}"#);
        assert!(!warning && none.contains("nobody is asked"));
        assert!(none.contains("set by the organization"));
        for degraded in [
            r#"{"lookup": "system", "system_error": "no DNS server is set"}"#,
            r#"{"lookup": "none", "choice_unreadable": true}"#,
            "",
        ] {
            assert!(says(degraded).0, "{degraded}");
        }
        assert!(!says(r#"{"lookup": "system", "system_error": "x"}"#)
            .1
            .contains("Google"));
    }
}
