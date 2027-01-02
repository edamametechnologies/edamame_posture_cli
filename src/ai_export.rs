//! What of the AI details (agents, MCP servers, programs, folders, secrets,
//! findings) this device shares with the EDAMAME Hub: the two start flags,
//! what the daemon says of it at start, and `get-privacy`.
//!
//! The rules are the core's (`edamame_core::core_ai_sharing`): it reads the
//! two environment variables the flags are handed over in.

use clap::{parser::ValueSource, Arg, ArgAction, ArgMatches};
use edamame_core::api::api_privacy::{
    get_ai_detail_sharing, rpc_get_ai_detail_sharing, rpc_get_usage_and_crash_reports,
    AiDetailSharingAPI,
};
use edamame_core::core_ai_sharing::{categories_typed, CATEGORIES_ENV, EXPORT_ENV};

const EXPORT_ALL_KEY: &str = "export_ai_failure_details";
/// The flag that names the categories, and the key of the service
/// configuration.
pub const CATEGORIES_KEY: &str = "export_ai_details";
/// What `--export-ai-failure-details` shares: every category, by name, so
/// that the names of folders are a thing this command line asked for.
const EVERY_CATEGORY: &str = "agents,folders,findings,mcp_servers,programs,secrets";
const FOLDERS: &str = "folders";

const EXPORT_ALL_HELP: &str = "Share the details of the AI checks with the Hub (Intune/managed fleets): the agents and MCP servers found, the programs behind them, the names of the folders the agents used, the kinds of exposed secrets, and the findings. Never the content of a file. --export-ai-details shares some of them only. The environment variable alone leaves out the folders";
const CATEGORIES_HELP: &str = "Share these details of the AI checks with the Hub, and no other: a comma-separated list of agents, mcp, programs, folders, secrets, findings. Turns the sharing on by itself; with --export-ai-failure-details it narrows it";

/// The two flags of every start command.
pub fn start_args() -> Vec<Arg> {
    vec![
        Arg::new(EXPORT_ALL_KEY)
            .long("export-ai-failure-details")
            .help(EXPORT_ALL_HELP)
            .env(EXPORT_ENV)
            .action(ArgAction::SetTrue),
        Arg::new(CATEGORIES_KEY)
            .long("export-ai-details")
            .value_name("CATEGORIES")
            .help(CATEGORIES_HELP)
            .env(CATEGORIES_ENV)
            .value_parser(|value: &str| categories_typed(value).map(Option::unwrap_or_default)),
    ]
}

/// What a start command asks to share.
#[derive(Debug, PartialEq)]
enum Asked {
    Nothing,
    /// A "yes" that names no category: the core shares those it did before
    /// there were folder names, and the folders once somebody names them.
    AllButFolders,
    /// The categories named, as the core reads them.
    These(String),
}

fn asked(matches: &ArgMatches) -> Asked {
    let listed = matches
        .get_one::<String>(CATEGORIES_KEY)
        .filter(|list| !list.is_empty());
    let is_typed = matches.value_source(EXPORT_ALL_KEY) == Some(ValueSource::CommandLine);
    match listed {
        Some(list) => Asked::These(list.clone()),
        // Whoever types the flag has its help, which names the folders.
        None if is_typed => Asked::These(EVERY_CATEGORY.to_string()),
        // Its environment variable may have been set before there were any.
        None if matches.get_flag(EXPORT_ALL_KEY) => Asked::AllButFolders,
        None => Asked::Nothing,
    }
}

/// Hand what the start command asks for to the daemon this process starts, or
/// becomes, through the environment.
pub fn hand_over(matches: &ArgMatches) {
    match asked(matches) {
        Asked::Nothing => {}
        Asked::AllButFolders => std::env::set_var(EXPORT_ENV, "force"),
        Asked::These(categories) => hand_over_list(&categories),
    }
}

/// Hand over the categories the service configuration names, or those of a
/// command line.
pub fn hand_over_list(categories: &str) {
    std::env::set_var(EXPORT_ENV, "force");
    std::env::set_var(CATEGORIES_ENV, categories);
}

/// The categories the service configuration names, as the core reads them;
/// `None` when it names none. A name that is no category is refused.
pub fn from_conf(value: &str) -> Result<Option<String>, String> {
    categories_typed(value)
        .map_err(|e| format!("{} '{}' names what is {}", CATEGORIES_KEY, value.trim(), e))
}

fn words_for(category: &str) -> &str {
    match category {
        "mcp_servers" => "MCP servers",
        FOLDERS => "names of the folders the agents used",
        "secrets" => "kinds of exposed secrets",
        other => other,
    }
}

/// What is shared, in the words the daemon's log and the terminal give it.
fn notice(sharing: &AiDetailSharingAPI) -> Vec<String> {
    let shared: Vec<&str> = sharing
        .categories
        .iter()
        .filter(|category| category.shared)
        .map(|category| words_for(&category.category))
        .collect();
    if shared.is_empty() {
        return vec!["AI details: not shared with the Hub".to_string()];
    }
    let by = match sharing.decided_by.as_str() {
        "organization" => " (decided by the organization)",
        "command_line" => " (decided by the command line of this service)",
        _ => "",
    };
    let mut lines = vec![format!(
        "AI details: shared with the Hub{}: {}. Never the content of a file",
        by,
        shared.join(", ")
    )];
    let folders = |shares: bool| {
        sharing
            .categories
            .iter()
            .any(|category| category.category == FOLDERS && category.shared == shares)
    };
    if folders(true) {
        lines.push(
            "AI details: folder names are sent as they are written on this computer, such as ~/Clients/acme, for the last 30 days, to your organization's Hub. To leave them out: --export-ai-details agents,mcp,programs,secrets,findings"
                .to_string(),
        );
    } else if sharing.folders_notice_needed {
        lines.push(
            "AI details: folder names are not sent: nobody asked for them by name. To send them, add folders to --export-ai-details"
                .to_string(),
        );
    }
    lines
}

/// What of the AI details leaves this device once the daemon reports to a
/// Hub. Empty when none does, which needs no notice.
pub fn notice_at_start() -> Vec<String> {
    let sharing = get_ai_detail_sharing();
    if sharing.categories.iter().any(|category| category.shared) {
        notice(&sharing)
    } else {
        Vec::new()
    }
}

/// `get-privacy`: what the running daemon shares, for a person to read.
pub fn background_get_privacy() -> i32 {
    let answer = |e: anyhow::Error| {
        eprintln!("Error getting what is shared: {}", e);
        crate::ERROR_CODE_SERVER_ERROR
    };
    let reports: String = match rpc_get_usage_and_crash_reports(
        &crate::EDAMAME_CA_PEM,
        &crate::EDAMAME_CLIENT_PEM,
        &crate::EDAMAME_CLIENT_KEY,
        &crate::EDAMAME_TARGET,
    ) {
        Ok(reports) => reports,
        Err(e) => return answer(e),
    };
    let sharing = match rpc_get_ai_detail_sharing(
        &crate::EDAMAME_CA_PEM,
        &crate::EDAMAME_CLIENT_PEM,
        &crate::EDAMAME_CLIENT_KEY,
        &crate::EDAMAME_TARGET,
    ) {
        Ok(sharing) => sharing,
        Err(e) => return answer(e),
    };
    println!("Privacy:");
    for line in crate::report_opt_outs::privacy_lines(&reports) {
        println!("{}", line);
    }
    print!("{}", sharing);
    for line in notice(&sharing) {
        println!("{}", line);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use edamame_core::api::api_privacy::AiDetailCategoryAPI;

    /// What each way to ask hands over, on each start command. The process'
    /// own environment holds neither variable here.
    #[test]
    #[serial_test::serial(process_env)]
    fn a_start_command_asks_for_every_category_or_for_a_list() {
        std::env::remove_var(EXPORT_ENV);
        std::env::remove_var(CATEGORIES_ENV);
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
            let some = |list: &str| Asked::These(list.to_string());
            assert_eq!(asked_by(&[]).unwrap(), Asked::Nothing);
            assert_eq!(
                asked_by(&["--export-ai-failure-details"]).unwrap(),
                some(EVERY_CATEGORY)
            );
            let list = ["--export-ai-details", "agents,mcp,Programs"];
            assert_eq!(
                asked_by(&list).unwrap(),
                some("agents,mcp_servers,programs")
            );
            let both = ["--export-ai-failure-details", list[0], list[1]];
            assert_eq!(
                asked_by(&both).unwrap(),
                some("agents,mcp_servers,programs"),
                "the list narrows"
            );
            assert_eq!(
                asked_by(&["--export-ai-details", ""]).unwrap(),
                Asked::Nothing
            );
            // A typing mistake is an error, not a category less.
            assert!(asked_by(&["--export-ai-details", "agents,folder"]).is_err());

            std::env::set_var(CATEGORIES_ENV, "folders");
            assert_eq!(asked_by(&[]).unwrap(), some("folders"));
            std::env::remove_var(CATEGORIES_ENV);

            // The variable of the older flag names no folder.
            std::env::set_var(EXPORT_ENV, "true");
            assert_eq!(asked_by(&[]).unwrap(), Asked::AllButFolders);
            assert_eq!(
                asked_by(&list).unwrap(),
                some("agents,mcp_servers,programs"),
                "the list narrows"
            );
            std::env::set_var(EXPORT_ENV, "false");
            assert_eq!(asked_by(&[]).unwrap(), Asked::Nothing);
            std::env::remove_var(EXPORT_ENV);
        }
    }

    /// What the daemon a start command becomes shares with only the variable
    /// of the older flag set, as a service or a container may have it.
    #[test]
    #[serial_test::serial(process_env)]
    fn the_variable_of_the_older_flag_shares_no_folder_name() {
        use edamame_core::core_ai_sharing::resolve_ai_detail_sharing;
        std::env::remove_var(CATEGORIES_ENV);
        std::env::set_var(EXPORT_ENV, "true");
        let matches = crate::cli::build_cli()
            .try_get_matches_from(["edamame_posture", "foreground-start"])
            .unwrap();
        hand_over(matches.subcommand().expect("a command").1);
        let shared = resolve_ai_detail_sharing(&Default::default()).shared();
        std::env::remove_var(EXPORT_ENV);
        std::env::remove_var(CATEGORIES_ENV);
        let mut but_folders: Vec<&str> = EVERY_CATEGORY.split(',').collect();
        but_folders.retain(|category| *category != FOLDERS);
        let mut shared: Vec<&str> = shared.iter().map(String::as_str).collect();
        shared.sort_unstable();
        assert_eq!(shared, but_folders);
    }

    /// The six names are the core's.
    #[test]
    fn every_category_is_what_the_core_knows() {
        assert_eq!(
            categories_typed(EVERY_CATEGORY).unwrap().unwrap().len(),
            EVERY_CATEGORY.len()
        );
        assert_eq!(EVERY_CATEGORY.split(',').count(), 6);
    }

    fn sharing(shared: &[&str], folders_notice_needed: bool) -> AiDetailSharingAPI {
        AiDetailSharingAPI {
            sharing: !shared.is_empty(),
            decided_by: "command_line".to_string(),
            categories: EVERY_CATEGORY
                .split(',')
                .map(|category| AiDetailCategoryAPI {
                    category: category.to_string(),
                    enabled: true,
                    shared: shared.contains(&category),
                    locked: true,
                })
                .collect(),
            folders_notice_needed,
        }
    }

    /// The notice names what is sent, and says so when folder names are.
    #[test]
    fn the_notice_says_what_leaves_the_computer() {
        let every: Vec<&str> = EVERY_CATEGORY.split(',').collect();
        let all = notice(&sharing(&every, false));
        assert_eq!(all.len(), 2);
        assert!(all[0].contains("names of the folders the agents used"));
        assert!(all[1].contains("~/Clients/acme") && all[1].contains("To leave them out"));

        let some = notice(&sharing(&["agents", "programs"], false));
        assert_eq!(some.len(), 1);
        assert!(some[0].contains("agents, programs") && !some[0].contains("folder"));

        let older = notice(&sharing(&["agents"], true));
        assert!(older[1].contains("folder names are not sent"));
        assert_eq!(
            notice(&sharing(&[], false)),
            ["AI details: not shared with the Hub"]
        );
    }
}
