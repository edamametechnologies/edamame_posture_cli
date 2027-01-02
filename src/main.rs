mod ai_export;
mod background;
mod base;
mod cancel_script;
mod cli;
mod daemon;
mod gate_scope;
mod kill_switch;
mod llm_key;
mod name_lookup;
mod report_opt_outs;
mod service;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod system_path;
use anyhow::Result;
use background::*;
use base::*;
use base64::prelude::*;
use clap::Command;
use clap_complete::{generate, Generator, Shell};
use cli::build_cli;
use daemon::*;
use edamame_core::api::api_core::*;
use edamame_core::api::api_flodbadd::*;
use edamame_core::api::api_trust::*;
use envcrypt::envc;
use lazy_static::lazy_static;
use machine_uid;
use regex::Regex;
use std::io;
use std::process::exit;
use std::thread::sleep;
use std::time::{Duration, Instant};
#[cfg(target_os = "windows")]
use tracing::{error, info, warn};
use uuid::Uuid;

// Posture runs threat-model scripts in process, as root or an administrator
// in CI and as a service: it must load only models an Ed25519-signed
// manifest covers, as the helper does (`edamame_helper/src/server.rs`).
// The feature reaches foundation through edamame_core's default features;
// a dependency line that dropped them would drop the verification silently.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
const _: () = assert!(
    edamame_foundation::model_authenticity::ENFORCED,
    "edamame_posture must be built with edamame_foundation's model-signatures feature (edamame_core's default features, Cargo.toml)"
);

const ERROR_CODE_MISMATCH: i32 = 1;
const ERROR_CODE_SERVER_ERROR: i32 = 2;
const ERROR_CODE_PARAM: i32 = 3;
const ERROR_CODE_TIMEOUT: i32 = 4;

/// How long the daemon and `lanscan` wait for the gateway detection. A LAN
/// this host cannot reach (the probe fails, or no consent holds for the
/// network) never completes it; the daemon used to wait forever there, before
/// even connecting to the Hub.
pub(crate) const GATEWAY_DETECTION_TIMEOUT: Duration = Duration::from_secs(120);

lazy_static! {
    pub static ref EDAMAME_TARGET: String =
        envc!("EDAMAME_CORE_TARGET").trim_matches('"').to_string();
    pub static ref EDAMAME_CA_PEM: String = envc!("EDAMAME_CA_PEM").trim_matches('"').to_string();
    pub static ref EDAMAME_CLIENT_PEM: String =
        envc!("EDAMAME_CLIENT_PEM").trim_matches('"').to_string();
    pub static ref EDAMAME_CLIENT_KEY: String =
        envc!("EDAMAME_CLIENT_KEY").trim_matches('"').to_string();
}

fn parse_digits_only(s: &str) -> Result<String, String> {
    if s.chars().all(|c| c.is_ascii_digit()) {
        Ok(s.to_string())
    } else {
        Err(String::from("PIN must contain digits only"))
    }
}

// Must be a valid FQDN, allow empty strings
fn parse_fqdn(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Ok(s.to_string());
    }
    // This regex matches valid FQDNs according to RFC 1035
    let fqdn_regex =
        Regex::new(r"^(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+)(?:[A-Za-z]{2,})$")
            .unwrap();

    if fqdn_regex.is_match(s) {
        Ok(s.to_string())
    } else {
        Err(String::from("Invalid FQDN"))
    }
}

// Must not be an email address, allow empty strings
fn parse_username(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Ok(s.to_string());
    }
    if s.contains('@') {
        return Err(String::from("Invalid username format"));
    }
    Ok(s.to_string())
}

// Must be an email address, allow empty strings
fn parse_email(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Ok(s.to_string());
    }
    if !s.contains('@') || !s.contains('.') {
        return Err(String::from("Invalid email format"));
    }
    Ok(s.to_string())
}

fn parse_signature(s: &str) -> Result<String, String> {
    // Try decode the base64 string
    match BASE64_STANDARD.decode(&s) {
        Ok(decoded_signature) => {
            // Check if 32 bytes
            if decoded_signature.len() != 32 {
                return Err(String::from("Invalid signature format"));
            }
        }
        Err(_) => {
            return Err(String::from("Invalid signature format"));
        }
    }
    Ok(s.to_string())
}

pub fn initialize_core(
    device_id: String,
    computing: bool,
    reporting: bool,
    community: bool,
    server: bool,
    capture: bool,
    verbose: bool,
) {
    // Set device ID
    // Prefix is the machine uid
    // Can return an empty string under Linux
    let mut machine_uid = match machine_uid::get() {
        Ok(uid) => uid,
        Err(_) => "".to_string(),
    };
    machine_uid = if machine_uid.is_empty() {
        // Create a fallback for Linux
        match std::fs::read_to_string("/sys/class/dmi/id/product_uuid") {
            Ok(uid) => uid,
            Err(_) => {
                // Create a random UUID
                let uuid = Uuid::new_v4();
                uuid.to_string()
            }
        }
    } else {
        machine_uid
    };

    let mut device = SystemInfoAPI {
        device_id: "".to_string(),
        model: "".to_string(),
        brand: "".to_string(),
        os_name: "".to_string(),
        os_version: "".to_string(),
        ebpf_support: "".to_string(),
        ip4: "".to_string(),
        ip6: "".to_string(),
        mac: "".to_string(),
        peer_ids: vec![],
        is_online: false,
        // posture CLI has no Flutter app version; the core's own
        // CARGO_PKG_VERSION is reported separately as $app_version_string.
        flutter_app_version: "".to_string(),
    };
    if device_id != "" {
        device.device_id = (machine_uid + "/" + device_id.as_str()).to_string();
    }

    // "posture" writes rolling logs to /var/log/edamame/ with stdout suppressed (daemon mode).
    // "posture_verbose" skips file logging and emits to stdout (for systemd/OpenRC or interactive -v).
    let executable_type = if verbose {
        "posture_verbose".to_string()
    } else {
        "posture".to_string()
    };

    initialize(
        executable_type,
        envc!("VERGEN_GIT_BRANCH").to_string(),
        "EN".to_string(),
        device,
        computing,
        reporting,
        community,
        server,
        // Usage statistics are on by default; `report_opt_outs` turns them
        // off for this process before it gets here
        true,
        false,
    );

    if capture {
        initialize_pcap();
    }
}

fn print_completions<G: Generator>(gen: G, cmd: &mut Command) {
    generate(gen, cmd, cmd.get_name().to_string(), &mut io::stdout());
}

fn run() {
    // As root on Linux and macOS: the system PATH, before anything else runs
    // (no thread exists yet), so no tool posture starts by name comes from a
    // directory of the caller's PATH (`system_path`).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    system_path::use_system_path_when_root();

    let args: Vec<String> = std::env::args().collect();

    // The detached supervisor `background-start` spawns (Unix): it runs
    // `background-process` with the same arguments and never returns.
    #[cfg(unix)]
    {
        if args.len() > 1 && args[1] == daemon::DAEMON_SUPERVISOR_COMMAND {
            daemon::run_daemon_supervisor(&args[2..]);
        }
    }

    if args.len() > 1 && args[1] == "background-process" {
        // Don't call ensure_admin() here, the core is not initialized yet
        if args.len() == 17 {
            // The launcher hands the PIN over in EDAMAME_PIN, never in argv
            // (visible in the process list); args[4] stays as an empty slot
            // so the 17-argument layout is unchanged.
            let pin = if args[4].is_empty() {
                std::env::var("EDAMAME_PIN").unwrap_or_default()
            } else {
                args[4].to_string()
            };
            std::env::remove_var("EDAMAME_PIN");
            let disconnected = std::env::var_os(cli::DISCONNECTED_ENV).is_some();
            std::env::remove_var(cli::DISCONNECTED_ENV);
            run_background(
                args[2].to_string(), // user
                args[3].to_string(), // domain
                pin,
                args[5].to_string(),            // device_id
                args[6].to_string() == "true",  // lan_scanning
                args[7].to_string() == "true",  // packet_capture
                args[8].to_string(),            // whitelist_name
                args[9].to_string() == "true",  // fail_on_whitelist
                args[10].to_string() == "true", // fail_on_blacklist
                args[11].to_string() == "true", // fail_on_findings
                args[12].to_string() == "true", // cancel_on_violation
                args[13].to_string() == "true", // local_traffic
                false,                          // verbose
                args[14].to_string(),           // agentic_mode
                if args[15] == "none" {
                    None
                } else {
                    Some(args[15].to_string())
                }, // agentic_provider
                args[16].parse().unwrap_or(300), // agentic_interval
                // The LLM API key comes from the file or the variable named
                // in the environment. The start command has read the file:
                // one that is refused now leaves the daemon without a key,
                // and `background_configure_agentic` says so in the log.
                llm_key::of_this_process().unwrap_or_default(),
                disconnected,
            );
        } else {
            eprintln!(
                "Invalid arguments for background process: {:?} (expected 17, got {})",
                args,
                args.len()
            );
            // Exit with an error code
            std::process::exit(1);
        }
    } else {
        run_base();
    }
}

/// The LLM API key of a start command; the start ends here when the file
/// that should hold it is refused, before anything runs without a key.
fn start_llm_key(sub_matches: &clap::ArgMatches) -> Option<String> {
    llm_key::of_start(sub_matches).unwrap_or_else(|e| {
        eprintln!("{}", e);
        std::process::exit(ERROR_CODE_PARAM);
    })
}

/// Whether the key `--llm-api-key` / `EDAMAME_LLM_API_KEY` carries is an
/// EDAMAME Portal key. With a bring-your-own provider it is that provider's
/// key (`background_configure_agentic` saves it), and saving it as the
/// Portal credential first would hand, for instance, an AWS Bedrock or a
/// Mistral key to the Portal.
fn llm_key_is_for_portal(agentic_provider: Option<&str>) -> bool {
    !matches!(
        agentic_provider,
        Some("claude" | "openai" | "ollama" | "bedrock" | "mistral")
    )
}

/// Whether a start chooses EDAMAME's Portal as its AI provider: `edamame` as
/// `--agentic-provider`, or a Portal key without a provider.
fn start_chooses_portal(agentic_provider: Option<&str>, llm_api_key: Option<&str>) -> bool {
    match agentic_provider {
        Some(provider) => provider == "edamame",
        None => llm_api_key.is_some_and(|key| !key.is_empty()),
    }
}

/// This process, the launcher or the daemon of `background-start-disconnected`,
/// opens no connection to EDAMAME's services. Before the core starts.
fn start_disconnected(agentic_provider: Option<&str>, llm_api_key: Option<&str>) {
    edamame_core::core_disconnected::start_disconnected(start_chooses_portal(
        agentic_provider,
        llm_api_key,
    ));
}

pub fn run_background(
    user: String,
    domain: String,
    pin: String,
    device_id: String,
    lan_scanning: bool,
    packet_capture: bool,
    whitelist_name: String,
    fail_on_whitelist: bool,
    fail_on_blacklist: bool,
    fail_on_findings: bool,
    cancel_on_violation: bool,
    local_traffic: bool,
    verbose: bool,
    agentic_mode: String,
    agentic_provider: Option<String>,
    agentic_interval: u64,
    llm_api_key: Option<String>,
    disconnected: bool,
) {
    if disconnected {
        start_disconnected(agentic_provider.as_deref(), llm_api_key.as_deref());
    }

    // Initialize the core with all options enabled
    // Verbose is set by the caller
    initialize_core(device_id, true, true, true, true, packet_capture, verbose);

    // Admin check here (after core initialization)
    ensure_admin();

    // Set EDAMAME Portal LLM API key if provided (for AI assistant)
    if let Some(ref key) = llm_api_key {
        if !key.is_empty() && llm_key_is_for_portal(agentic_provider.as_deref()) {
            edamame_core::api::api_agentic::agentic_set_edamame_api_key(key.clone());
        }
    }

    background_process(
        user,
        domain,
        pin,
        lan_scanning,
        packet_capture,
        whitelist_name,
        fail_on_whitelist,
        fail_on_blacklist,
        fail_on_findings,
        cancel_on_violation,
        local_traffic,
        agentic_mode,
        agentic_provider,
        agentic_interval,
        disconnected,
    );
}

/// Whether an `enroll_with_token` answer (`{"success": bool, ...}`) is a
/// success.
pub(crate) fn enrollment_succeeded(outcome: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(outcome)
        .ok()
        .and_then(|v| v.get("success").and_then(|s| s.as_bool()))
        .unwrap_or(false)
}

fn ensure_admin() {
    let admin_status = get_admin_status();
    if !admin_status {
        eprintln!("This command requires admin privileges, exiting...");
        exit_process(1);
    }
}

/// Stop the ETW trace sessions this process started (Windows). They are
/// kernel objects that outlive their process: flodbadd stops them from the
/// CRT exit hook when `main` returns, which `std::process::exit`
/// (`ExitProcess`) skips. A no-op when ETW never started in this process.
/// Windows only: posture builds flodbadd with `etw` there and nowhere else.
pub(crate) fn stop_etw_sessions() {
    #[cfg(target_os = "windows")]
    flodbadd::l7_etw::shutdown();
}

/// `std::process::exit` for a process that may run capture or the file
/// monitor (a daemon, a one-shot capture): the ETW sessions stop first.
pub(crate) fn exit_process(code: i32) -> ! {
    stop_etw_sessions();
    exit(code)
}

fn run_base() {
    let mut exit_code = 0;
    let mut is_background = false;

    let mut cmd = build_cli();
    let matches = cmd.clone().get_matches();

    // Handle completion subcommand before other commands
    if let Some(("completion", sub_matches)) = matches.subcommand() {
        let shell = sub_matches.get_one::<Shell>("SHELL").unwrap();
        print_completions(*shell, &mut cmd);
        return;
    }

    // Check for verbose flag count
    let verbose_level = matches.get_count("verbose");
    let log_level = match verbose_level {
        0 => None,
        1 => {
            println!("Info logging enabled.");
            Some("info")
        }
        2 => {
            println!("Debug logging enabled.");
            Some("debug")
        }
        _ => {
            println!("Trace logging enabled.");
            Some("trace")
        }
    };

    if let Some(level) = log_level {
        std::env::set_var("EDAMAME_LOG_LEVEL", level);
    }

    let verbose = verbose_level > 0;

    match matches.subcommand() {
        ////////////////
        // Base commands
        ////////////////
        Some(("get-score", _)) => {
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            base_get_score(true);
        }
        Some(("lanscan", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            // Initialize network
            set_network(NetworkAPI {
                interfaces: vec![],
                scanned_interfaces: vec![],
                is_ethernet: true,
                is_wifi: false,
                is_vpn: false,
                is_tethering: false,
                is_mobile: false,
                wifi_bssid: "".to_string(),
                wifi_ip: "".to_string(),
                wifi_submask: "".to_string(),
                wifi_gateway: "".to_string(),
                wifi_broadcast: "".to_string(),
                wifi_name: "".to_string(),
                wifi_ipv6: "".to_string(),
                // Must be in RFC3339 format, set to EPOCH
                last_seen: "1970-01-01T00:00:00Z".to_string(),
                last_name: "".to_string(),
            });

            // Grant consent
            grant_consent();

            // Wait for the gateway detection to complete, bounded
            let deadline = Instant::now() + GATEWAY_DETECTION_TIMEOUT;
            let mut last_gateway_scan = get_last_gateway_scan();
            while last_gateway_scan.is_empty() && Instant::now() < deadline {
                println!("Waiting for gateway detection to complete...");
                sleep(Duration::from_secs(5));
                last_gateway_scan = get_last_gateway_scan();
            }
            if last_gateway_scan.is_empty() {
                eprintln!(
                    "Gateway detection did not complete within {} seconds: the LAN is not reachable from this host.",
                    GATEWAY_DETECTION_TIMEOUT.as_secs()
                );
                exit_code = ERROR_CODE_TIMEOUT;
            } else {
                println!("Gateway detection complete");

                // Request a LAN scan
                _ = get_lanscan(true, false, false);

                // Wait for the LAN scan to complete
                base_lanscan();
            }
        }
        Some(("capture", sub_matches)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, true, verbose);
            ensure_admin();

            let seconds = sub_matches.get_one::<u64>("SECONDS").unwrap_or(&900);
            let whitelist_name = sub_matches
                .get_one::<String>("WHITELIST_NAME")
                .map_or("", |v| v);
            let zeek_format = sub_matches.get_one::<bool>("ZEEK_FORMAT").unwrap_or(&false);
            let local_traffic = sub_matches
                .get_one::<bool>("LOCAL_TRAFFIC")
                .unwrap_or(&false);
            base_capture(*seconds, whitelist_name, *zeek_format, *local_traffic);
        }
        Some(("get-core-info", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            base_get_core_info();
        }
        Some(("get-device-info", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            base_get_device_info();
        }
        Some(("request-pin", sub_matches)) => {
            // No admin check needed here
            let user = sub_matches.get_one::<String>("USER").unwrap().to_string();
            let domain = sub_matches.get_one::<String>("DOMAIN").unwrap().to_string();
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = base_request_pin(user, domain);
        }
        Some(("get-core-version", _)) => {
            // No admin check needed here
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            base_get_core_version();
        }
        Some(("remediate-all-threats", sub_matches)) => {
            let remediations_to_skip = sub_matches
                .get_one::<String>("REMEDIATIONS")
                .unwrap_or(&String::new())
                .to_string();
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            base_remediate(&remediations_to_skip)
        }
        Some(("remediate-all-threats-force", _)) => {
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            base_remediate("");
        }
        Some(("remediate-threat", sub_matches)) => {
            let threat_id = sub_matches
                .get_one::<String>("THREAT_ID")
                .expect("THREAT_ID not provided")
                .to_string();
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, false);
            ensure_admin();
            exit_code = base_remediate_threat(threat_id);
        }
        // The dismiss-* commands act on the daemon's LAN scan and capture over
        // RPC: a one-shot core has neither, so a local call only looked
        // successful.
        Some(("dismiss-device", sub_matches)) => {
            let ip_address = sub_matches
                .get_one::<String>("IP_ADDRESS")
                .expect("IP_ADDRESS not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dismiss_device(ip_address);
            is_background = true;
        }
        Some(("dismiss-device-port", sub_matches)) => {
            let ip_address = sub_matches
                .get_one::<String>("IP_ADDRESS")
                .expect("IP_ADDRESS not provided")
                .to_string();
            let port = *sub_matches
                .get_one::<u16>("PORT")
                .expect("PORT not provided");
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dismiss_device_port(ip_address, port);
            is_background = true;
        }
        Some(("dismiss-session", sub_matches)) => {
            let session_uid = sub_matches
                .get_one::<String>("SESSION_UID")
                .expect("SESSION_UID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dismiss_session(session_uid);
            is_background = true;
        }
        Some(("dismiss-session-process", sub_matches)) => {
            let session_uid = sub_matches
                .get_one::<String>("SESSION_UID")
                .expect("SESSION_UID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dismiss_session_process(session_uid);
            is_background = true;
        }
        Some(("check-policy-for-domain", sub_matches)) => {
            let domain = sub_matches.get_one::<String>("DOMAIN").unwrap().to_string();
            let policy_name = sub_matches
                .get_one::<String>("POLICY_NAME")
                .unwrap()
                .to_string();
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            // Needed as we will compute the score
            ensure_admin();
            exit_code = base_check_policy_for_domain(domain, policy_name);
        }
        Some(("check-policy-for-domain-with-signature", sub_matches)) => {
            let signature = sub_matches
                .get_one::<String>("SIGNATURE")
                .unwrap()
                .to_string();
            let domain = sub_matches.get_one::<String>("DOMAIN").unwrap().to_string();
            let policy_name = sub_matches
                .get_one::<String>("POLICY_NAME")
                .unwrap()
                .to_string();
            // Initialize the core with all options disabled (we will not compute the score not rely on local score but rather call the backend)
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = base_check_policy_for_domain_with_signature(signature, domain, policy_name);
        }
        Some(("check-policy", sub_matches)) => {
            let minimum_score = *sub_matches.get_one::<f32>("MINIMUM_SCORE").unwrap();
            let threat_ids = sub_matches
                .get_one::<String>("THREAT_IDS")
                .unwrap()
                .to_string();
            let tag_prefixes = sub_matches
                .get_one::<String>("TAG_PREFIXES")
                .map(|s| s.to_string())
                .unwrap_or_else(|| String::new());
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            exit_code = base_check_policy(minimum_score, threat_ids, tag_prefixes);
        }
        Some(("get-tag-prefixes", _)) => {
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            base_get_tag_prefixes();
        }
        Some(("augment-custom-whitelists", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            exit_code = background_augment_custom_whitelists();
            is_background = true;
        }
        Some(("merge-custom-whitelists", sub_matches)) => {
            let wl1 = sub_matches
                .get_one::<String>("WHITELIST_JSON_1")
                .expect("WHITELIST_JSON_1 not provided")
                .to_string();
            let wl2 = sub_matches
                .get_one::<String>("WHITELIST_JSON_2")
                .expect("WHITELIST_JSON_2 not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            exit_code = base_merge_custom_whitelists(wl1, wl2);
        }
        Some(("merge-custom-whitelists-from-files", sub_matches)) => {
            let wl_file1 = sub_matches
                .get_one::<String>("WHITELIST_FILE_1")
                .expect("WHITELIST_FILE_1 not provided");
            let wl_file2 = sub_matches
                .get_one::<String>("WHITELIST_FILE_2")
                .expect("WHITELIST_FILE_2 not provided");

            match (
                std::fs::read_to_string(wl_file1),
                std::fs::read_to_string(wl_file2),
            ) {
                (Ok(wl1), Ok(wl2)) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    ensure_admin();
                    exit_code = base_merge_custom_whitelists(wl1, wl2);
                }
                (Err(e), _) => {
                    eprintln!("Error reading whitelist file '{}': {}", wl_file1, e);
                    exit_code = ERROR_CODE_PARAM;
                }
                (_, Err(e)) => {
                    eprintln!("Error reading whitelist file '{}': {}", wl_file2, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("compare-custom-whitelists", sub_matches)) => {
            let wl1 = sub_matches
                .get_one::<String>("WHITELIST_JSON_1")
                .expect("WHITELIST_JSON_1 not provided")
                .to_string();
            let wl2 = sub_matches
                .get_one::<String>("WHITELIST_JSON_2")
                .expect("WHITELIST_JSON_2 not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            // No admin required for comparison
            exit_code = base_compare_custom_whitelists(wl1, wl2);
        }
        Some(("compare-custom-whitelists-from-files", sub_matches)) => {
            let wl_file1 = sub_matches
                .get_one::<String>("WHITELIST_FILE_1")
                .expect("WHITELIST_FILE_1 not provided");
            let wl_file2 = sub_matches
                .get_one::<String>("WHITELIST_FILE_2")
                .expect("WHITELIST_FILE_2 not provided");

            match (
                std::fs::read_to_string(wl_file1),
                std::fs::read_to_string(wl_file2),
            ) {
                (Ok(wl1), Ok(wl2)) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    // No admin required for comparison
                    exit_code = base_compare_custom_whitelists(wl1, wl2);
                }
                (Err(e), _) => {
                    eprintln!("Error reading whitelist file '{}': {}", wl_file1, e);
                    exit_code = ERROR_CODE_PARAM;
                }
                (_, Err(e)) => {
                    eprintln!("Error reading whitelist file '{}': {}", wl_file2, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("rollback-threat", sub_matches)) => {
            let threat_id = sub_matches
                .get_one::<String>("THREAT_ID")
                .expect("THREAT_ID not provided")
                .to_string();
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            exit_code = base_rollback_threat(threat_id);
        }
        Some(("get-threat-info", sub_matches)) => {
            let threat_id = sub_matches
                .get_one::<String>("THREAT_ID")
                .expect("THREAT_ID not provided")
                .to_string();
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            base_get_threat_info(threat_id);
        }
        Some(("list-threats", _)) => {
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            base_list_threats();
        }
        Some(("get-system-info", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            base_get_system_info();
        }
        Some(("request-signature", _)) => {
            // Initialize the core with computing enabled
            initialize_core("".to_string(), true, false, false, false, false, verbose);
            ensure_admin();
            // Display the score
            base_get_score(true);
            // Request the signature
            exit_code = base_request_signature();
        }
        Some(("request-report", sub_matches)) => {
            let email = sub_matches.get_one::<String>("EMAIL").unwrap().to_string();
            let signature = sub_matches
                .get_one::<String>("SIGNATURE")
                .unwrap()
                .to_string();
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = base_request_report(email, signature);
        }
        //////////////////////
        // Background commands
        //////////////////////
        Some(("background-logs", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);

            let logs = match rpc_get_all_logs(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            ) {
                Ok(logs) => logs,
                Err(e) => {
                    eprintln!("Error getting logs: {:?}", e);
                    exit_code = ERROR_CODE_SERVER_ERROR;
                    "".to_string()
                }
            };
            println!("{}", logs);
        }
        Some(("background-wait-for-connection", sub_matches)) => {
            let timeout = match sub_matches.get_one::<u64>("TIMEOUT") {
                Some(timeout) => timeout,
                None => {
                    println!("Timeout not provided, defaulting to 900 seconds");
                    &900
                }
            };
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            is_background = true;
            exit_code = background_wait_for_connection(*timeout);
        }
        Some(("background-get-sessions", sub_matches)) => {
            let zeek_format = sub_matches.get_flag("zeek-format");
            let local_traffic = sub_matches.get_flag("include-local-traffic");
            exit_code = get_sessions_command(sub_matches, |gates| {
                // Initialize the core with all options disabled
                initialize_core("".to_string(), false, false, false, false, false, verbose);
                is_background = true;
                background_get_sessions(zeek_format, local_traffic, gates)
            });
        }
        Some(("background-get-exceptions", sub_matches)) => {
            let zeek_format = sub_matches.get_one::<bool>("ZEEK_FORMAT").unwrap_or(&false);
            let local_traffic = sub_matches
                .get_one::<bool>("LOCAL_TRAFFIC")
                .unwrap_or(&false);

            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_exceptions(*zeek_format, *local_traffic);
            is_background = true;
        }
        Some(("background-get-anomalous-sessions", sub_matches)) => {
            let zeek_format = sub_matches.get_one::<bool>("ZEEK_FORMAT").unwrap_or(&false);

            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_anomalous_sessions(*zeek_format);
            is_background = true;
        }
        Some(("background-get-blacklisted-sessions", sub_matches)) => {
            let zeek_format = sub_matches.get_one::<bool>("ZEEK_FORMAT").unwrap_or(&false);

            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_blacklisted_sessions(*zeek_format);
            is_background = true;
        }
        Some(("background-threats-info", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            exit_code = background_get_threats_info();
            is_background = true;
        }
        Some(("background-get-history", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_history();
            is_background = true;
        }
        Some(("background-start", sub_matches)) => {
            let user = sub_matches
                .get_one::<String>("user")
                .expect("user not provided")
                .to_string();
            let domain = sub_matches
                .get_one::<String>("domain")
                .expect("domain not provided")
                .to_string();
            let pin = match crate::cli::resolve_pin(sub_matches) {
                Ok((pin, _)) => pin,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(ERROR_CODE_PARAM);
                }
            };
            // The enrollment token reaches the daemon through its
            // environment (EDAMAME_ENROLLMENT_TOKEN), never through argv.
            match crate::cli::resolve_enrollment_token(sub_matches) {
                Ok(token) if !token.is_empty() => {
                    std::env::set_var(crate::cli::ENROLLMENT_TOKEN_ENV, token)
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(ERROR_CODE_PARAM);
                }
            }
            let device_id = sub_matches
                .get_one::<String>("device_id")
                .cloned()
                .unwrap_or_default();
            let network_scan = sub_matches.get_flag("network_scan");
            let packet_capture = sub_matches.get_flag("packet_capture");
            let (whitelist_name, fail_on_whitelist) = daemon::start_whitelist_settings(sub_matches);
            let fail_on_blacklist = sub_matches.get_flag("fail_on_blacklist");
            let fail_on_findings = sub_matches.get_flag("fail_on_findings");
            let cancel_on_violation = sub_matches.get_flag("cancel_on_violation");
            let include_local_traffic = sub_matches.get_flag("include_local_traffic");
            let agentic_mode = sub_matches
                .get_one::<String>("agentic_mode")
                .map_or("disabled", |v| v.as_str())
                .to_string();
            let agentic_provider = sub_matches
                .get_one::<String>("agentic_provider")
                .map(|v| v.to_string());
            let agentic_interval = *sub_matches
                .get_one::<u64>("agentic_interval")
                .unwrap_or(&3600);
            let llm_api_key = start_llm_key(sub_matches);
            ai_export::hand_over(sub_matches);
            report_opt_outs::OptOuts::from_matches(sub_matches).hand_over();
            // The agent kill switch modes reach the daemon through the
            // environment; a flag that is not given leaves the stored mode.
            kill_switch::StartRequest::from_matches(sub_matches).hand_over();
            name_lookup::hand_over(name_lookup::asked(sub_matches).as_deref());
            // The Hub-managed configuration opt-in reaches the daemon (and
            // this process's core) through the environment.
            match sub_matches.get_one::<String>("accept_managed_config") {
                Some(value) => std::env::set_var(crate::cli::ACCEPT_MANAGED_CONFIG_ENV, value),
                None => std::env::remove_var(crate::cli::ACCEPT_MANAGED_CONFIG_ENV),
            }
            std::env::remove_var(crate::cli::DISCONNECTED_ENV);

            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();

            // Set EDAMAME Portal LLM API key if provided (for AI assistant)
            if let Some(ref key) = llm_api_key {
                if !key.is_empty() && llm_key_is_for_portal(agentic_provider.as_deref()) {
                    edamame_core::api::api_agentic::agentic_set_edamame_api_key(key.clone());
                }
            }

            background_start(
                user,
                domain,
                pin,
                device_id,
                network_scan,
                packet_capture,
                whitelist_name,
                fail_on_whitelist,
                fail_on_blacklist,
                fail_on_findings,
                cancel_on_violation,
                include_local_traffic,
                agentic_mode,
                agentic_provider,
                agentic_interval,
            );
            is_background = true;
        }
        Some(("background-start-disconnected", sub_matches)) => {
            let network_scan = sub_matches.get_flag("network_scan");
            let packet_capture = sub_matches.get_flag("packet_capture");
            let (whitelist_name, fail_on_whitelist) = daemon::start_whitelist_settings(sub_matches);
            let fail_on_blacklist = sub_matches.get_flag("fail_on_blacklist");
            let fail_on_findings = sub_matches.get_flag("fail_on_findings");
            let cancel_on_violation = sub_matches.get_flag("cancel_on_violation");
            let include_local_traffic = sub_matches.get_flag("include_local_traffic");
            let agentic_mode = sub_matches
                .get_one::<String>("agentic_mode")
                .map_or("disabled", |v| v.as_str())
                .to_string();
            let agentic_provider = sub_matches
                .get_one::<String>("agentic_provider")
                .map(|v| v.to_string());
            let agentic_interval = *sub_matches
                .get_one::<u64>("agentic_interval")
                .unwrap_or(&3600);
            let llm_api_key = start_llm_key(sub_matches);
            ai_export::hand_over(sub_matches);
            report_opt_outs::OptOuts::from_matches(sub_matches).hand_over();
            // The agent kill switch modes reach the daemon through the
            // environment; a flag that is not given leaves the stored mode.
            kill_switch::StartRequest::from_matches(sub_matches).hand_over();
            name_lookup::hand_over(name_lookup::asked(sub_matches).as_deref());
            // Never reports to a Hub: no managed configuration to opt in to.
            std::env::remove_var(crate::cli::ACCEPT_MANAGED_CONFIG_ENV);
            // Neither this command nor the daemon, told through the
            // environment, opens a connection to EDAMAME's services.
            std::env::set_var(crate::cli::DISCONNECTED_ENV, "1");
            start_disconnected(agentic_provider.as_deref(), llm_api_key.as_deref());

            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();

            // Set EDAMAME Portal LLM API key if provided (for AI assistant)
            if let Some(ref key) = llm_api_key {
                if !key.is_empty() && llm_key_is_for_portal(agentic_provider.as_deref()) {
                    edamame_core::api::api_agentic::agentic_set_edamame_api_key(key.clone());
                }
            }

            background_start(
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "".to_string(),
                network_scan,
                packet_capture,
                whitelist_name,
                fail_on_whitelist,
                fail_on_blacklist,
                fail_on_findings,
                cancel_on_violation,
                include_local_traffic,
                agentic_mode,
                agentic_provider,
                agentic_interval,
            );
            is_background = true;
        }
        Some(("foreground-start", sub_matches)) => {
            let user = sub_matches
                .get_one::<String>("user")
                .expect("user not provided")
                .to_string();
            let domain = sub_matches
                .get_one::<String>("domain")
                .expect("domain not provided")
                .to_string();
            let pin = match crate::cli::resolve_pin(sub_matches) {
                Ok((pin, _)) => pin,
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(ERROR_CODE_PARAM);
                }
            };
            // The enrollment token reaches the daemon through its
            // environment (EDAMAME_ENROLLMENT_TOKEN), never through argv.
            match crate::cli::resolve_enrollment_token(sub_matches) {
                Ok(token) if !token.is_empty() => {
                    std::env::set_var(crate::cli::ENROLLMENT_TOKEN_ENV, token)
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(ERROR_CODE_PARAM);
                }
            }
            let device_id = sub_matches
                .get_one::<String>("device_id")
                .cloned()
                .unwrap_or_default();
            let network_scan = sub_matches.get_flag("network_scan");
            let packet_capture = sub_matches.get_flag("packet_capture");
            let (whitelist_name, fail_on_whitelist) = daemon::start_whitelist_settings(sub_matches);
            let fail_on_blacklist = sub_matches.get_flag("fail_on_blacklist");
            let fail_on_findings = sub_matches.get_flag("fail_on_findings");
            let cancel_on_violation = sub_matches.get_flag("cancel_on_violation");
            let include_local_traffic = sub_matches.get_flag("include_local_traffic");
            let agentic_mode = sub_matches
                .get_one::<String>("agentic_mode")
                .map_or("disabled", |v| v.as_str())
                .to_string();
            let agentic_provider = sub_matches
                .get_one::<String>("agentic_provider")
                .map(|v| v.to_string());
            let agentic_interval = *sub_matches
                .get_one::<u64>("agentic_interval")
                .unwrap_or(&3600);
            let llm_api_key = start_llm_key(sub_matches);
            ai_export::hand_over(sub_matches);
            report_opt_outs::OptOuts::from_matches(sub_matches).hand_over();
            // The agent kill switch modes reach the daemon through the
            // environment; a flag that is not given leaves the stored mode.
            kill_switch::StartRequest::from_matches(sub_matches).hand_over();
            name_lookup::hand_over(name_lookup::asked(sub_matches).as_deref());
            // The Hub-managed configuration opt-in reaches the daemon (and
            // this process's core) through the environment.
            match sub_matches.get_one::<String>("accept_managed_config") {
                Some(value) => std::env::set_var(crate::cli::ACCEPT_MANAGED_CONFIG_ENV, value),
                None => std::env::remove_var(crate::cli::ACCEPT_MANAGED_CONFIG_ENV),
            }

            if let Some(line) = daemon::whitelist_check_at_start(
                fail_on_whitelist,
                cancel_on_violation,
                &whitelist_name,
            ) {
                eprintln!("{}", line);
            }

            // Directly call the background process
            run_background(
                user,
                domain,
                pin,
                device_id,
                network_scan,
                packet_capture,
                whitelist_name,
                fail_on_whitelist,
                fail_on_blacklist,
                fail_on_findings,
                cancel_on_violation,
                include_local_traffic,
                verbose,
                agentic_mode,
                agentic_provider,
                agentic_interval,
                llm_api_key,
                false,
            );
        }
        Some(("background-stop", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_stop();
            is_background = true;
        }
        Some(("background-status", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_status();
            is_background = true;
        }
        Some(("background-last-report-signature", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_last_report_signature();
            is_background = true;
        }
        Some(("background-set-custom-whitelists", sub_matches)) => {
            let whitelist_json = sub_matches
                .get_one::<String>("WHITELIST_JSON")
                .expect("WHITELIST_JSON not provided")
                .to_string();
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            // Replacing the whitelist the daemon enforces is an operator
            // action.
            ensure_admin();
            exit_code = background_set_custom_whitelists(whitelist_json);
            is_background = true;
        }
        Some(("background-set-custom-whitelists-from-file", sub_matches)) => {
            let whitelist_file = sub_matches
                .get_one::<String>("WHITELIST_FILE")
                .expect("WHITELIST_FILE not provided");
            match std::fs::read_to_string(whitelist_file) {
                Ok(whitelist_json) => {
                    // Initialize the core with all options disabled
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    ensure_admin();
                    exit_code = background_set_custom_whitelists(whitelist_json);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("Error reading whitelist file '{}': {}", whitelist_file, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-set-whitelist", sub_matches)) => {
            let whitelist_name = sub_matches
                .get_one::<String>("WHITELIST_NAME")
                .expect("WHITELIST_NAME not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            exit_code = background_set_whitelist(whitelist_name);
            is_background = true;
        }
        Some(("background-evaluate-custom-whitelists-from-file", sub_matches)) => {
            let whitelist_file = sub_matches
                .get_one::<String>("WHITELIST_FILE")
                .expect("WHITELIST_FILE not provided");
            let since = sub_matches
                .get_one::<String>("since")
                .cloned()
                .unwrap_or_default();
            let json_output = sub_matches.get_flag("json");
            match std::fs::read_to_string(whitelist_file) {
                Ok(whitelist_json) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    exit_code =
                        background_evaluate_custom_whitelists(whitelist_json, since, json_output);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("Error reading whitelist file '{}': {}", whitelist_file, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-augment-custom-whitelists-from-file", sub_matches)) => {
            let whitelist_file = sub_matches
                .get_one::<String>("WHITELIST_FILE")
                .expect("WHITELIST_FILE not provided");
            let since = sub_matches
                .get_one::<String>("since")
                .cloned()
                .unwrap_or_default();
            match std::fs::read_to_string(whitelist_file) {
                Ok(whitelist_json) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    exit_code = background_augment_custom_whitelists_from(whitelist_json, since);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("Error reading whitelist file '{}': {}", whitelist_file, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-set-custom-blacklists", sub_matches)) => {
            let blacklist_json = sub_matches
                .get_one::<String>("BLACKLIST_JSON")
                .expect("BLACKLIST_JSON not provided")
                .to_string();
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_set_custom_blacklists(blacklist_json);
            is_background = true;
        }
        Some(("background-set-custom-blacklists-from-file", sub_matches)) => {
            let blacklist_file = sub_matches
                .get_one::<String>("BLACKLIST_FILE")
                .expect("BLACKLIST_FILE not provided");
            match std::fs::read_to_string(blacklist_file) {
                Ok(blacklist_json) => {
                    // Initialize the core with all options disabled
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    exit_code = background_set_custom_blacklists(blacklist_json);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("Error reading blacklist file '{}': {}", blacklist_file, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-create-custom-whitelists", sub_matches)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            let include_process = sub_matches.get_flag("include-process");
            if include_process {
                exit_code = background_create_custom_whitelists_with_process();
            } else {
                exit_code = background_create_custom_whitelists();
            }
            is_background = true;
        }
        Some(("background-create-and-set-custom-whitelists", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            ensure_admin();
            exit_code = background_create_and_set_custom_whitelists();
            is_background = true;
        }
        Some(("background-score", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_score();
            is_background = true;
        }
        Some(("background-get-blacklists", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_blacklists();
            is_background = true;
        }
        Some(("background-get-whitelists", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_whitelists();
            is_background = true;
        }
        Some(("background-get-whitelist-name", _)) => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_whitelist_name();
            is_background = true;
        }
        // MCP Server commands (canonical names are background-mcp-*, aliases are mcp-*)
        Some(("background-mcp-generate-psk", _)) => {
            // No core initialization needed - pure function
            exit_code = background_mcp_generate_psk();
            is_background = true;
        }
        Some(("background-mcp-start", sub_matches)) => {
            let port = *sub_matches.get_one::<u16>("PORT").unwrap_or(&3000);
            let psk = sub_matches.get_one::<String>("PSK").cloned();
            let all_interfaces = sub_matches.get_flag("all-interfaces");
            // Initialize core (MCP server needs core manager)
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_start(port, psk, all_interfaces);
            is_background = true;
        }
        Some(("background-mcp-stop", _)) => {
            // Initialize core
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_stop();
            is_background = true;
        }
        Some(("background-mcp-status", _)) => {
            // Initialize core
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_status();
            is_background = true;
        }
        Some(("background-agentic-summary", _)) => {
            // Initialize core
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_summary();
            is_background = true;
        }
        Some(("background-agentic-start", sub_matches)) => {
            let mode = sub_matches
                .get_one::<String>("MODE")
                .map_or("analyze", |v| v.as_str());
            let interval_secs = *sub_matches.get_one::<u64>("INTERVAL_SECS").unwrap_or(&3600);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_start(mode, interval_secs);
            is_background = true;
        }
        Some(("background-agentic-stop", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_stop();
            is_background = true;
        }
        Some(("background-agentic-status", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_status();
            is_background = true;
        }
        Some(("background-agent-kill-switch-status", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = kill_switch::background_agent_kill_switch_status();
            is_background = true;
        }
        Some(("background-get-privacy", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = ai_export::background_get_privacy();
            is_background = true;
        }
        Some(("background-divergence-upsert-model", sub_matches)) => {
            let model_json = sub_matches
                .get_one::<String>("MODEL_JSON")
                .expect("MODEL_JSON not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_upsert_model(model_json);
            is_background = true;
        }
        Some(("background-divergence-upsert-model-from-file", sub_matches)) => {
            let model_file = sub_matches
                .get_one::<String>("MODEL_FILE")
                .expect("MODEL_FILE not provided");
            match std::fs::read_to_string(model_file) {
                Ok(model_json) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    exit_code = background_divergence_upsert_model(model_json);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("Error reading model file '{}': {}", model_file, e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-divergence-get-model", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_get_model();
            is_background = true;
        }
        Some(("background-divergence-clear-model", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_clear_model();
            is_background = true;
        }
        Some(("background-divergence-start", sub_matches)) => {
            let interval_secs = *sub_matches.get_one::<u64>("INTERVAL_SECS").unwrap_or(&120);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_start(interval_secs);
            is_background = true;
        }
        Some(("background-divergence-adjudication-mode", sub_matches)) => {
            let mode = sub_matches
                .get_one::<String>("MODE")
                .cloned()
                .unwrap_or_else(|| "llm".to_string());
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = crate::background::background_divergence_adjudication_mode(&mode);
            is_background = true;
        }
        Some(("background-divergence-stop", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_stop();
            is_background = true;
        }
        Some(("background-divergence-status", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_status();
            is_background = true;
        }
        Some(("background-divergence-get-verdict", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_get_verdict();
            is_background = true;
        }
        Some(("background-divergence-get-history", sub_matches)) => {
            let limit = *sub_matches.get_one::<usize>("LIMIT").unwrap_or(&20);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_get_history(limit);
            is_background = true;
        }
        Some(("background-divergence-dismiss", sub_matches)) => {
            let finding_key = sub_matches
                .get_one::<String>("FINDING_KEY")
                .expect("FINDING_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_dismiss(finding_key);
            is_background = true;
        }
        Some(("background-divergence-undismiss", sub_matches)) => {
            let finding_key = sub_matches
                .get_one::<String>("FINDING_KEY")
                .expect("FINDING_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_undismiss(finding_key);
            is_background = true;
        }
        Some(("background-divergence-reset-suppressions", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_divergence_reset_suppressions();
            is_background = true;
        }
        Some(("background-attack-pattern-start", sub_matches)) => {
            let interval_secs = *sub_matches.get_one::<u64>("INTERVAL_SECS").unwrap_or(&60);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_start(interval_secs);
            is_background = true;
        }
        Some(("background-attack-pattern-adjudication-mode", sub_matches)) => {
            let mode = sub_matches
                .get_one::<String>("MODE")
                .cloned()
                .unwrap_or_else(|| "llm".to_string());
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = crate::background::background_attack_pattern_adjudication_mode(&mode);
            is_background = true;
        }
        Some(("background-attack-pattern-stop", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_stop();
            is_background = true;
        }
        Some(("background-attack-pattern-status", sub_matches)) => {
            let fail_on_findings = sub_matches.get_flag("fail-on-findings");
            match sub_matches
                .get_one::<String>("since")
                .map(|text| gate_scope::parse_since(text))
                .transpose()
            {
                Ok(since) => {
                    initialize_core("".to_string(), false, false, false, false, false, verbose);
                    exit_code = background_attack_pattern_status(fail_on_findings, since);
                    is_background = true;
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit_code = ERROR_CODE_PARAM;
                }
            }
        }
        Some(("background-attack-pattern-findings", sub_matches)) => {
            let active_only = sub_matches.get_flag("active-only");
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_findings(active_only);
            is_background = true;
        }
        Some(("background-attack-pattern-dismiss", sub_matches)) => {
            let finding_key = sub_matches
                .get_one::<String>("FINDING_KEY")
                .expect("FINDING_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_dismiss(finding_key);
            is_background = true;
        }
        Some(("background-attack-pattern-undismiss", sub_matches)) => {
            let finding_key = sub_matches
                .get_one::<String>("FINDING_KEY")
                .expect("FINDING_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_undismiss(finding_key);
            is_background = true;
        }
        Some(("background-attack-pattern-reset-suppressions", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_reset_suppressions();
            is_background = true;
        }
        Some(("background-attack-pattern-debug-trace", sub_matches)) => {
            let report_id = sub_matches.get_one::<String>("REPORT_ID").cloned();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_debug_trace(report_id);
            is_background = true;
        }
        Some(("background-attack-pattern-finding-details", sub_matches)) => {
            let finding_key = sub_matches
                .get_one::<String>("FINDING_KEY")
                .expect("FINDING_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_attack_pattern_finding_details(finding_key);
            is_background = true;
        }
        Some(("background-clear-attack-pattern-history", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_clear_attack_pattern_history();
            is_background = true;
        }
        Some(("background-agentic-dismiss-with-scope", sub_matches)) => {
            let request_json = sub_matches
                .get_one::<String>("REQUEST_JSON")
                .expect("REQUEST_JSON not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_dismiss_with_scope(request_json);
            is_background = true;
        }
        Some(("background-agentic-list-dismissal-rules", sub_matches)) => {
            let domain = sub_matches.get_one::<String>("domain").cloned();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_list_dismissal_rules(domain);
            is_background = true;
        }
        Some(("background-agentic-remove-dismissal-rule", sub_matches)) => {
            let rule_id = sub_matches
                .get_one::<String>("RULE_ID")
                .expect("RULE_ID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agentic_remove_dismissal_rule(rule_id);
            is_background = true;
        }
        // Agent Visibility (MCP discovery / component inventory / capability graph / recursion)
        Some(("background-agent-visibility-refresh", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_visibility_refresh();
            is_background = true;
        }
        Some(("background-visibility-summary", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_visibility_summary();
            is_background = true;
        }
        Some(("background-mcp-inventory", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_inventory();
            is_background = true;
        }
        Some(("background-mcp-findings", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_findings();
            is_background = true;
        }
        Some(("background-agent-component-inventories", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_component_inventories();
            is_background = true;
        }
        Some(("background-capability-graph", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_capability_graph();
            is_background = true;
        }
        Some(("background-recursion-risk", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_recursion_risk();
            is_background = true;
        }
        Some(("background-agent-fleet-overview", sub_matches)) => {
            let window_minutes = sub_matches
                .get_one::<u64>("WINDOW_MINUTES")
                .copied()
                .unwrap_or(1440);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_fleet_overview(window_minutes);
            is_background = true;
        }
        Some(("background-agent-failure-clusters", sub_matches)) => {
            let window_minutes = sub_matches
                .get_one::<u64>("WINDOW_MINUTES")
                .copied()
                .unwrap_or(1440);
            let agent_type = sub_matches
                .get_one::<String>("agent")
                .cloned()
                .unwrap_or_default();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_failure_clusters(window_minutes, agent_type);
            is_background = true;
        }
        Some(("background-agent-budgets", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_budgets();
            is_background = true;
        }
        Some(("background-set-agent-budget", sub_matches)) => {
            let agent_type = sub_matches
                .get_one::<String>("AGENT_TYPE")
                .cloned()
                .unwrap_or_default();
            let daily_cost_usd_cap = sub_matches
                .get_one::<f64>("DAILY_COST_USD_CAP")
                .copied()
                .unwrap_or(0.0);
            let daily_token_cap = sub_matches
                .get_one::<u64>("DAILY_TOKEN_CAP")
                .copied()
                .unwrap_or(0);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code =
                background_set_agent_budget(agent_type, daily_cost_usd_cap, daily_token_cap);
            is_background = true;
        }
        Some(("background-agent-inventory", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_inventory();
            is_background = true;
        }
        Some(("background-graph-reachability", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_graph_reachability();
            is_background = true;
        }
        Some(("background-effective-capabilities", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_effective_capabilities();
            is_background = true;
        }
        Some(("background-metrics-history", sub_matches)) => {
            let family = sub_matches
                .get_one::<String>("FAMILY")
                .cloned()
                .unwrap_or_default();
            let granularity = sub_matches
                .get_one::<String>("granularity")
                .cloned()
                .unwrap_or_else(|| "hourly".to_string());
            let range_minutes = sub_matches
                .get_one::<u64>("range-minutes")
                .copied()
                .unwrap_or(1440);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_metrics_history(family, granularity, range_minutes);
            is_background = true;
        }
        Some(("background-augmentation-report", sub_matches)) => {
            let window_minutes = sub_matches
                .get_one::<u64>("window-minutes")
                .copied()
                .unwrap_or(1440);
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_augmentation_report(window_minutes);
            is_background = true;
        }
        Some(("background-mcp-endpoints", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_mcp_endpoints();
            is_background = true;
        }
        Some(("background-visibility-capture-tier", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_visibility_capture_tier();
            is_background = true;
        }
        Some(("background-set-visibility-capture-tier", sub_matches)) => {
            let tier = sub_matches
                .get_one::<String>("TIER")
                .expect("TIER not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_set_visibility_capture_tier(tier);
            is_background = true;
        }
        // INC-5 Flight Recorder
        Some(("background-refresh-run-provenance", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_refresh_run_provenance();
            is_background = true;
        }
        Some(("background-list-runs", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_list_recent_runs();
            is_background = true;
        }
        Some(("background-run-provenance", sub_matches)) => {
            let run_id = sub_matches
                .get_one::<String>("RUN_ID")
                .expect("RUN_ID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_run_provenance(run_id);
            is_background = true;
        }
        Some(("background-explain-run-event", sub_matches)) => {
            let run_id = sub_matches
                .get_one::<String>("RUN_ID")
                .expect("RUN_ID not provided")
                .to_string();
            let event_id = sub_matches
                .get_one::<String>("EVENT_ID")
                .expect("EVENT_ID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_explain_run_event(run_id, event_id);
            is_background = true;
        }
        // INC-6 Drift Timeline
        Some(("background-refresh-agent-drift", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_refresh_agent_drift();
            is_background = true;
        }
        Some(("background-agent-drift", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_drift();
            is_background = true;
        }
        Some(("background-agent-drift-timeline", sub_matches)) => {
            let agent_key = sub_matches
                .get_one::<String>("AGENT_KEY")
                .expect("AGENT_KEY not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_agent_drift_timeline(agent_key);
            is_background = true;
        }
        Some(("background-explain-agent-drift", sub_matches)) => {
            let agent_key = sub_matches
                .get_one::<String>("AGENT_KEY")
                .expect("AGENT_KEY not provided")
                .to_string();
            let event_id = sub_matches
                .get_one::<String>("EVENT_ID")
                .expect("EVENT_ID not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_explain_agent_drift(agent_key, event_id);
            is_background = true;
        }
        // INC-7 Data-Flow Map
        Some(("background-refresh-dataflow-maps", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_refresh_dataflow_maps();
            is_background = true;
        }
        Some(("background-dataflow-maps", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dataflow_maps();
            is_background = true;
        }
        Some(("background-dataflow-map", sub_matches)) => {
            let agent_type = sub_matches
                .get_one::<String>("AGENT_TYPE")
                .expect("AGENT_TYPE not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_dataflow_map(agent_type);
            is_background = true;
        }
        // INC-8 Memory & RAG inventory
        Some(("background-refresh-memory-inventory", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_refresh_memory_inventory();
            is_background = true;
        }
        Some(("background-memory-inventory", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_memory_inventory();
            is_background = true;
        }
        // INC-9 A2A mapping
        Some(("background-refresh-a2a-graph", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_refresh_a2a_graph();
            is_background = true;
        }
        Some(("background-a2a-graph", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_a2a_graph();
            is_background = true;
        }
        // Transcript Observer controls
        Some(("background-observer-status", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_observer_status();
            is_background = true;
        }
        Some(("background-observer-enable", sub_matches)) => {
            let agent_type = sub_matches
                .get_one::<String>("AGENT_TYPE")
                .expect("AGENT_TYPE not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_observer_set_enabled(agent_type, true);
            is_background = true;
        }
        Some(("background-observer-disable", sub_matches)) => {
            let agent_type = sub_matches
                .get_one::<String>("AGENT_TYPE")
                .expect("AGENT_TYPE not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_observer_set_enabled(agent_type, false);
            is_background = true;
        }
        Some(("background-observer-tick", sub_matches)) => {
            let agent_type = sub_matches
                .get_one::<String>("AGENT_TYPE")
                .expect("AGENT_TYPE not provided")
                .to_string();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_observer_tick(agent_type);
            is_background = true;
        }
        Some(("background-start-file-monitor", sub_matches)) => {
            let paths: Vec<String> = sub_matches
                .get_one::<String>("paths")
                .map(|p| p.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_start_file_monitor(&paths);
            is_background = true;
        }
        Some(("background-stop-file-monitor", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_stop_file_monitor();
            is_background = true;
        }
        Some(("background-file-monitor-status", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_file_monitor_status();
            is_background = true;
        }
        Some(("background-get-file-events", sub_matches)) => {
            let fail_on_suspicious = sub_matches.get_flag("fail-on-suspicious");
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_get_file_events(fail_on_suspicious);
            is_background = true;
        }
        Some(("background-clear-file-events", _)) => {
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            exit_code = background_clear_file_events();
            is_background = true;
        }
        // Neither the core nor a daemon: the package's removal runs it after
        // the daemon stopped.
        Some((kill_switch::RELEASE_ALL_COMMAND, _)) => {
            exit_code = kill_switch::agent_quarantine_release_all();
        }
        // Native service: service-run / install-service / uninstall-service
        Some((name, sub_matches)) if service::is_service_command(name) => {
            exit_code = service::run_command(name, sub_matches, verbose);
        }
        _ => {
            // Initialize the core with all options disabled
            initialize_core("".to_string(), false, false, false, false, false, verbose);
            eprintln!("Invalid command, use --help for more information");
            exit_code = ERROR_CODE_PARAM;
        }
    }

    // Dump the logs in case of server or timeout error when calling the background process
    if is_background && (exit_code == ERROR_CODE_SERVER_ERROR || exit_code == ERROR_CODE_TIMEOUT) {
        let logs = match rpc_get_all_logs(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(logs) => logs,
            Err(e) => {
                eprintln!("Error getting logs: {:?}", e);
                "".to_string()
            }
        };
        // Diagnostics, on stderr: standard output is the command's own answer
        // (JSON for `--json` and most background commands), and a script that
        // reads it must not find the daemon's log there.
        if !logs.is_empty() {
            eprintln!("{}", logs);
        }
    }

    // Some lightweight commands never initialize the shared runtime.
    if edamame_foundation::runtime::is_initialized() {
        terminate(false);
    }

    exit_process(exit_code);
}

fn initialize_pcap() {
    // On Windows, ensure Npcap is installed before setting DLL directory
    #[cfg(target_os = "windows")]
    {
        // Log rather than print: in daemon mode stdout/stderr are discarded, so a
        // failed install here used to surface only as a later, causeless
        // "Npcap is not installed" from the capture layer.
        if !flodbadd::npcap_utils::is_npcap_installed() {
            warn!("Npcap required for packet capture; installing automatically");
            match flodbadd::npcap_utils::auto_install_npcap_silent(None) {
                Ok(_) => info!("Npcap installed successfully"),
                Err(e) => error!(
                    "Npcap install failed, packet capture will be disabled: {}",
                    e
                ),
            }
        } else {
            info!("Npcap is already installed");
        }
    }

    // Windows: set DLL directory if Npcap is present so loader can find wpcap.dll/Packet.dll
    #[cfg(target_os = "windows")]
    {
        let _ = flodbadd::npcap_utils::configure_npcap_runtime();
    }
}

pub fn main() {
    run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llm_key_is_for_portal_only_without_an_own_provider() {
        for provider in [None, Some("edamame"), Some("none")] {
            assert!(llm_key_is_for_portal(provider), "{:?}", provider);
        }
        // Every bring-your-own provider the CLI takes: its key goes to that
        // provider only.
        for provider in cli::AGENTIC_PROVIDERS
            .iter()
            .filter(|p| !matches!(**p, "edamame" | "none"))
        {
            assert!(!llm_key_is_for_portal(Some(*provider)), "{}", provider);
        }
        assert!(!llm_key_is_for_portal(Some("mistral")));
    }

    /// A disconnected start reaches the Portal only when it chose it: named
    /// as the provider, or a Portal key and no other provider.
    #[test]
    fn a_start_chooses_the_portal_by_name_or_by_key() {
        assert!(start_chooses_portal(Some("edamame"), None));
        assert!(start_chooses_portal(Some("edamame"), Some("key")));
        assert!(start_chooses_portal(None, Some("key")));
        assert!(!start_chooses_portal(None, None));
        assert!(!start_chooses_portal(None, Some("")));
        for provider in cli::AGENTIC_PROVIDERS.iter().filter(|p| **p != "edamame") {
            assert!(
                !start_chooses_portal(Some(*provider), Some("key")),
                "{}",
                provider
            );
        }
    }
}
