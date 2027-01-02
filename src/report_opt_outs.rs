//! Usage statistics and crash reports, turned off where the daemon is started:
//! the two start flags, their keys in the service configuration, what the
//! daemon says of it at start, and the two lines of `get-privacy`.
//!
//! The rule is the core's (`edamame_core::core_report_opt_outs`): it reads the
//! two environment variables an "off" is handed over in. They hold for every
//! command of this program, and an "off" anywhere wins: the flag, the service
//! configuration, the environment or the saved preference.

use clap::{Arg, ArgAction, ArgMatches};
use edamame_core::api::api_privacy::get_usage_and_crash_reports;
use edamame_core::core_report_opt_outs::{on_or_off, CRASH_REPORTS_ENV, USAGE_STATISTICS_ENV};

const NO_USAGE_STATISTICS: &str = "no_usage_statistics";
const NO_CRASH_REPORTS: &str = "no_crash_reports";

const NO_USAGE_STATISTICS_HELP: &str = "Send no usage statistics to EDAMAME (sent by default). EDAMAME_USAGE_STATISTICS=off in the environment says the same, for every command";
const NO_CRASH_REPORTS_HELP: &str = "Send no crash or error report to EDAMAME (sent by default). EDAMAME_CRASH_REPORTS=off in the environment says the same, for every command";

/// The two flags of every start command.
pub fn start_args() -> Vec<Arg> {
    vec![
        Arg::new(NO_USAGE_STATISTICS)
            .long("no-usage-statistics")
            .help(NO_USAGE_STATISTICS_HELP)
            .action(ArgAction::SetTrue),
        Arg::new(NO_CRASH_REPORTS)
            .long("no-crash-reports")
            .help(NO_CRASH_REPORTS_HELP)
            .action(ArgAction::SetTrue),
    ]
}

/// What a start turns off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptOuts {
    pub usage_statistics: bool,
    pub crash_reports: bool,
}

impl OptOuts {
    /// The two flags of a start command.
    pub fn from_matches(matches: &ArgMatches) -> Self {
        Self {
            usage_statistics: matches.get_flag(NO_USAGE_STATISTICS),
            crash_reports: matches.get_flag(NO_CRASH_REPORTS),
        }
    }

    /// The two keys of the service configuration, read with `get`.
    pub fn from_conf(get: impl Fn(&str) -> String) -> Result<Self, String> {
        let is_off = |key: &str| value_of(key, &get(key)).map(|value| value == Some(false));
        Ok(Self {
            usage_statistics: is_off("usage_statistics")?,
            crash_reports: is_off("crash_reports")?,
        })
    }

    /// Hand an "off" to the daemon this process starts, or becomes, through
    /// the environment, before anything is sent. What is not turned off here
    /// leaves the variable as it is: it may say so itself.
    pub fn hand_over(self) {
        for (off, name) in [
            (self.usage_statistics, USAGE_STATISTICS_ENV),
            (self.crash_reports, CRASH_REPORTS_ENV),
        ] {
            if off {
                std::env::set_var(name, "off");
            }
        }
    }
}

/// The value of one key: empty is "not set"; what is neither on nor off is
/// refused, as somebody may have meant "off".
fn value_of(key: &str, value: &str) -> Result<Option<bool>, String> {
    let value = value.trim();
    match on_or_off(value) {
        None if value.is_empty() => Ok(None),
        None => Err(format!("{} '{}' is not one of on, off", key, value)),
        said => Ok(said),
    }
}

/// One of the two, as the core answers it.
fn said_of(reports: &serde_json::Value, which: &str) -> String {
    let report = &reports[which];
    let state = match report["enabled"].as_bool() {
        Some(true) => "on",
        Some(false) => "off",
        None => return "not answered".to_string(),
    };
    let by = match report["decided_by"].as_str() {
        Some("command_line") => " (decided by the start options of this daemon)",
        _ => "",
    };
    format!("{}{}", state, by)
}

/// The daemon's line at start when one of the two is off.
pub fn notice_at_start() -> Option<String> {
    notice(&get_usage_and_crash_reports())
}

fn notice(reports: &str) -> Option<String> {
    let reports: serde_json::Value = serde_json::from_str(reports).unwrap_or_default();
    let is_off = |which: &str| reports[which]["enabled"] == false;
    (is_off("usage_statistics") || is_off("crash_reports")).then(|| {
        format!(
            "Usage statistics: {}; crash reports: {}",
            said_of(&reports, "usage_statistics"),
            said_of(&reports, "crash_reports")
        )
    })
}

/// The two lines of `get-privacy`, from what the daemon answered.
pub fn privacy_lines(reports: &str) -> [String; 2] {
    let reports: serde_json::Value = serde_json::from_str(reports).unwrap_or_default();
    [
        format!(
            "  - Usage statistics: {}",
            said_of(&reports, "usage_statistics")
        ),
        format!("  - Crash reports: {}", said_of(&reports, "crash_reports")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use edamame_core::core_report_opt_outs::StartOptOuts;

    const CONNECTED: [&str; 6] = ["--user", "u", "--domain", "example.com", "--pin", "123456"];

    fn clear() {
        std::env::remove_var(USAGE_STATISTICS_ENV);
        std::env::remove_var(CRASH_REPORTS_ENV);
    }

    /// Each start command takes both flags, and what it hands over is what
    /// the core refuses in the process that gets it.
    #[test]
    #[serial_test::serial(process_env)]
    fn a_start_command_hands_over_each_flag() {
        for (command, account) in [
            ("background-start", CONNECTED.as_slice()),
            ("start", CONNECTED.as_slice()),
            ("foreground-start", CONNECTED.as_slice()),
            ("background-start-disconnected", &[]),
        ] {
            for (flags, usage_statistics, crash_reports) in [
                (&[][..], false, false),
                (&["--no-usage-statistics"][..], true, false),
                (&["--no-crash-reports"][..], false, true),
                (
                    &["--no-crash-reports", "--no-usage-statistics"][..],
                    true,
                    true,
                ),
            ] {
                clear();
                let line = [&["edamame_posture", command][..], account, flags].concat();
                let matches = crate::cli::build_cli().try_get_matches_from(line).unwrap();
                OptOuts::from_matches(matches.subcommand().expect("a command").1).hand_over();
                assert_eq!(
                    StartOptOuts::from_environment(),
                    StartOptOuts {
                        usage_statistics,
                        crash_reports,
                    },
                    "{command} {flags:?}"
                );
            }
        }
        // Nothing given leaves what the caller's environment says.
        std::env::set_var(USAGE_STATISTICS_ENV, "off");
        std::env::remove_var(CRASH_REPORTS_ENV);
        OptOuts::default().hand_over();
        assert!(StartOptOuts::from_environment().usage_statistics);
        clear();
    }

    #[test]
    fn the_configuration_keys_take_on_and_off() {
        let read = |usage: &str, crash: &str| {
            OptOuts::from_conf(|key| match key {
                "usage_statistics" => usage.to_string(),
                "crash_reports" => crash.to_string(),
                other => panic!("{other}"),
            })
        };
        let off = |usage_statistics, crash_reports| {
            Ok(OptOuts {
                usage_statistics,
                crash_reports,
            })
        };
        assert_eq!(read("", "  "), off(false, false));
        assert_eq!(read("on", " On "), off(false, false));
        assert_eq!(read(" Off ", ""), off(true, false));
        assert_eq!(read("true", "false"), off(false, true));
        assert_eq!(
            read("never", ""),
            Err("usage_statistics 'never' is not one of on, off".to_string())
        );
        assert_eq!(
            read("off", "of"),
            Err("crash_reports 'of' is not one of on, off".to_string())
        );
    }

    fn answer(usage: (bool, &str), crash: (bool, &str)) -> String {
        serde_json::json!({
            "usage_statistics": {"enabled": usage.0, "decided_by": usage.1},
            "crash_reports": {"enabled": crash.0, "decided_by": crash.1},
        })
        .to_string()
    }

    #[test]
    fn what_is_off_is_said_with_who_decided() {
        let (on, off_here) = ((true, "person"), (false, "command_line"));
        assert_eq!(notice(&answer(on, on)), None, "nothing to say");
        assert_eq!(
            notice(&answer(on, off_here)).as_deref(),
            Some("Usage statistics: on; crash reports: off (decided by the start options of this daemon)")
        );
        assert_eq!(
            notice(&answer((false, "person"), on)).as_deref(),
            Some("Usage statistics: off; crash reports: on")
        );
        assert_eq!(
            privacy_lines(&answer(off_here, on)),
            [
                "  - Usage statistics: off (decided by the start options of this daemon)",
                "  - Crash reports: on",
            ]
        );
        assert_eq!(notice(""), None);
        assert_eq!(
            privacy_lines(""),
            [
                "  - Usage statistics: not answered",
                "  - Crash reports: not answered",
            ]
        );
    }
}
