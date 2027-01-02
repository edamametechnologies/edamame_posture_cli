use crate::background::background_display_sessions;
use crate::EDAMAME_CA_PEM;
use crate::EDAMAME_CLIENT_KEY;
use crate::EDAMAME_CLIENT_PEM;
use crate::EDAMAME_TARGET;
use crate::{
    base_get_core_info, base_get_core_version, base_lanscan, connect_domain, ERROR_CODE_MISMATCH,
    ERROR_CODE_PARAM, GATEWAY_DETECTION_TIMEOUT,
};
use edamame_core::api::api_core::*;
use edamame_core::api::api_flodbadd::*;
use edamame_core::api::api_score::*;
use edamame_core::api::api_trust::*;
use std::env;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

pub fn background_process(
    user: String,
    domain: String,
    pin: String,
    lan_scanning: bool,
    packet_capture: bool,
    whitelist_name: String,
    fail_on_whitelist: bool,
    fail_on_blacklist: bool,
    fail_on_findings: bool,
    cancel_on_violation: bool,
    local_traffic: bool,
    agentic_mode: String,
    agentic_provider: Option<String>,
    agentic_interval: u64,
    disconnected: bool,
) {
    let whitelist_display = if whitelist_name.is_empty() {
        "<none>"
    } else {
        whitelist_name.as_str()
    };

    if disconnected {
        info!(
            "Started without a connection: no Hub account, no usage event, no error report, and no download from EDAMAME; the detection models and lists are the ones this version carries, or the last ones an earlier connected start downloaded"
        );
    }

    info!(
        "Starting background process with user: {}, domain: {}, lan_scanning: {}, packet_capture: {}, whitelist: {}, fail_on_whitelist: {}, fail_on_blacklist: {}, fail_on_findings: {}, local_traffic: {}",
        user, domain, lan_scanning, packet_capture, whitelist_display, fail_on_whitelist, fail_on_blacklist, fail_on_findings, local_traffic
    );

    // The agent kill switch modes this start asked for, handed over by the
    // launcher or the service configuration: read once, then gone from the
    // environment.
    let kill_switch_request = crate::kill_switch::StartRequest::take_from_env();

    // Before anything starts: a mode the organization's lock refuses is an
    // error, never a daemon running without the loops it was asked for.
    exit_if_managed_policy_refuses(&agentic_mode);
    // Before a capture asks anybody.
    crate::name_lookup::apply_or_exit();
    if packet_capture {
        crate::name_lookup::log_who_is_asked();
    }

    info!(
        "Live violation settings -> whitelist: {}, blacklist: {}, vulnerability_findings: {}, cancel_on_violation: {}",
        fail_on_whitelist, fail_on_blacklist, fail_on_findings, cancel_on_violation
    );
    if let Some(line) =
        whitelist_check_at_start(fail_on_whitelist, cancel_on_violation, &whitelist_name)
    {
        info!("{}", line);
    }
    if cancel_on_violation && packet_capture {
        info!("{}", CAPTURE_CHECK_START_LINE);
    }

    // The live gate's scope: on a persistent runner this daemon and the
    // finding history outlive a job, and a finding first seen before the job
    // (or before this daemon) must not cancel it.
    let gate_since = crate::gate_scope::GateSince::for_this_daemon();
    if cancel_on_violation && fail_on_findings {
        info!(
            "Live attack pattern gate: counts findings first seen since {} ({}); older active findings are logged as warnings",
            gate_since.since.to_rfc3339(),
            gate_since.origin
        );
    }

    // We are using the logger as we are in the background process

    // Show threats info (call core directly to avoid local RPC chatter)
    let score = get_score(false, false);
    println!(
        "Threat model name: {}, date: {}, signature: {}",
        score.model_name, score.model_date, score.model_signature
    );

    if let Some(line) = crate::report_opt_outs::notice_at_start() {
        info!("{}", line);
    }
    // Before anything leaves: what of the AI details will.
    for line in crate::ai_export::notice_at_start() {
        info!("{}", line);
    }

    // A Hub enrollment token (MDM deployment) handed over by the launcher,
    // the service conf or the environment: read once, then gone from the
    // environment so the daemon's children never inherit it.
    let enrollment_token = std::env::var(crate::cli::ENROLLMENT_TOKEN_ENV).unwrap_or_default();
    std::env::remove_var(crate::cli::ENROLLMENT_TOKEN_ENV);

    // Set credentials if not empty, otherwise the core will load saved credentials
    if user != "" && domain != "" {
        if pin.is_empty() && !enrollment_token.trim().is_empty() {
            // Enroll without the user's PIN; the core keeps the token and
            // then the device credential in the OS secret store. A device
            // already enrolled for this user reconnects without using it.
            info!(
                "Enrolling in the Hub with an enrollment token for user: {}, domain: {}",
                user, domain
            );
            let outcome = enroll_with_token(user.clone(), domain.clone(), enrollment_token);
            if !crate::enrollment_succeeded(&outcome) {
                // The Hub's refusal of a token (expired, revoked, already
                // enrolled) is the operator's input, not a product fault:
                // core logs it at warn!, and the outcome carries the Hub's
                // text, so it stays out of Sentry.
                warn!("Hub enrollment did not complete: {}", outcome);
            }
        } else {
            info!("Setting credentials for user: {}, domain: {}", user, domain);
            set_credentials(user, domain, pin);
        }
    }

    // Initialize network to autodetect (this will allow the core to detect the network interfaces and support whitelist operations)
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

    // Force LAN auto-scan to follow the explicit start option, overriding any
    // previously persisted value from earlier runs.
    set_auto_scan(lan_scanning);

    if lan_scanning || packet_capture {
        // Grant consent when either capability is required
        grant_consent();
    }

    // `--agentic-mode off` turns protection off BEFORE this daemon starts its
    // capture (`start_steps`): protection off stops the capture whoever
    // started it (the core's switch), so after the start it stopped the
    // daemon's own capture, and a start again would read as a capture stop
    // to the live gate. The other modes are applied further down, after the
    // Hub connection (see "Configure agentic AI").
    run_start_steps(&agentic_mode, packet_capture, |step| match step {
        StartStep::ProtectionOff => {
            info!("AI Assistant mode 'off': turning agentic protection off");
            if !crate::background::background_turn_agentic_protection_off() {
                // A lock that appeared since the start-up check refuses
                // the same way.
                exit_if_managed_policy_refuses(&agentic_mode);
                warn!("Failed to turn agentic protection off");
            }
        }
        StartStep::Capture => {
            if whitelist_name.is_empty() {
                info!("Packet capture enabled without whitelist enforcement.");
            } else {
                set_whitelist(whitelist_name.clone());
            }
            set_filter(if local_traffic {
                SessionFilterAPI::All
            } else {
                SessionFilterAPI::GlobalOnly
            });
            start_capture();
        }
    });
    if !packet_capture {
        info!("Packet capture disabled. Skipping capture initialization.");
    }

    // Scan the network interfaces
    if lan_scanning {
        info!("Scanning network interfaces...");

        if packet_capture {
            // Wait for the gateway detection, bounded: the Hub connection
            // below must not depend on the LAN. A network the scan cannot
            // reach (or with no consent) used to keep the daemon from ever
            // connecting (Windows CI, 2026-10-13).
            let deadline = Instant::now() + GATEWAY_DETECTION_TIMEOUT;
            let mut last_gateway_scan = get_last_gateway_scan();
            while last_gateway_scan.is_empty() && Instant::now() < deadline {
                info!("Waiting for gateway detection to complete...");
                sleep(Duration::from_secs(5));
                last_gateway_scan = get_last_gateway_scan();
            }

            if last_gateway_scan.is_empty() {
                warn!(
                    "Gateway detection did not complete within {}s; continuing without it (the LAN scan may not run)",
                    GATEWAY_DETECTION_TIMEOUT.as_secs()
                );
            } else {
                info!("Gateway detection complete, requesting a LAN scan...");
            }
        } else {
            info!("Packet capture disabled; requesting LAN scan without waiting for gateway detection.");
        }

        // Request a LAN scan
        _ = get_lanscan(true, false, false);

        // Wait for the scan to complete
        base_lanscan();
    }

    info!("LAN scan complete, starting connection status loop");

    // Connect domain
    if !disconnected {
        info!("Connecting to domain...");
        connect_domain();
    }

    // Request a score computation
    compute_score();

    // Configure agentic AI only when the operator explicitly opted in. When
    // `agentic_mode == "disabled"` (the default in /etc/edamame_posture.conf, and
    // the default for `edamame_posture_action` jobs that don't pass --agentic-mode),
    // the daemon MUST NOT call background_set_agentic_loop(false, ...): calling
    // it on every daemon restart overwrites operator-set persisted state every
    // time the service restarts. (Core 2.0 keeps the Assistant and both
    // detection engines off until an operator turns them on; --agentic-mode
    // analyze|auto is that switch here and turns all three on together.)
    //
    // Mirror the EDAMAME app behavior: at startup, hydrate from persisted state
    // (already done in initialize_core via hydrate_agentic_from_persisted_config)
    // and only mutate agentic state when the operator explicitly opted in via
    // --agentic-mode <something other than "disabled">.
    //
    // `--agentic-mode off` is the explicit opposite: it turned agentic
    // protection off (the Assistant and both detection engines), the same
    // switch as the app's protection button, before the capture started
    // (`start_steps`, above): not here, where it would stop the daemon's own
    // capture.
    let agentic_enabled = agentic_mode != "disabled" && agentic_mode != "off";
    if agentic_enabled {
        info!(
            "AI Assistant enabled: mode={}, provider={:?}, interval={}s",
            agentic_mode, agentic_provider, agentic_interval
        );

        if let Some(provider) = &agentic_provider {
            crate::background_configure_agentic(provider.clone());
        }

        if !crate::background_set_agentic_loop(agentic_enabled, agentic_interval, &agentic_mode) {
            // A lock that appeared since the start-up check refuses the
            // same way.
            exit_if_managed_policy_refuses(&agentic_mode);
            warn!("Failed to configure AI Assistant background loop");
        }

        // The operator asked for the LLM: the strict `llm` adjudication is
        // what a gate wants (G-46, fail closed when the model does not
        // answer), and the core's 2.0 default (`auto`) would run `advisory`
        // instead. Pin it unless a mode was already pinned explicitly; the
        // action's `adjudication_mode` input runs after start and overrides.
        crate::background::pin_llm_adjudication_when_auto();

        // A start-up pass even when the persisted last run is recent. When
        // the loop enabled above has already started its own pass, core
        // answers "busy" and this one returns quietly.
        info!("AI Assistant: Processing security todos...");
        crate::background_process_agentic(&agentic_mode);
    } else {
        info!(
            "AI Assistant mode 'disabled': leaving persisted agentic state untouched (the Assistant, attack pattern detection and divergence detection remain as last set by the operator; all three are off on a fresh install)"
        );
    }

    // The agent kill switch, now that the core is up and protection is
    // decided: hand it the modes this start asked for (none: the stored
    // setting stays), then say in the log what it does. It is not the live
    // gate below: the gate cancels the pipeline, the switch stops an agent's
    // own processes and the daemon, like the job, goes on.
    crate::kill_switch::start_in_daemon(kill_switch_request);

    // Loop forever as background process is running
    let mut violation_check_counter = 0u64;
    const VIOLATION_CHECK_INTERVAL: u64 = 10; // seconds (reduced from 30 for faster response)
    let mut live_gate = LiveGateState::default();
    let mut refusal_log = RefusalLog::default();
    let mut watch = LiveGateWatch::default();
    let checks = LiveGateChecks::of_start(
        fail_on_whitelist,
        fail_on_blacklist,
        fail_on_findings,
        packet_capture,
        local_traffic,
    );
    loop {
        // Sleep for 5 seconds
        sleep(Duration::from_secs(5));
        violation_check_counter += 5;

        if cancel_on_violation && violation_check_counter >= VIOLATION_CHECK_INTERVAL {
            violation_check_counter = 0;
            let cycle = live_gate_cycle(
                &DaemonRpc,
                || attack_pattern_findings_for_gate(&gate_since, &mut live_gate),
                &checks,
                &mut refusal_log,
                &mut watch,
            );
            // The cycle's lines go to the daemon's log, which the action
            // collects (stdout and stderr are /dev/null in background mode):
            // a check that cannot certify, when it is news (`RefusalLog`),
            // and the reason of a cancel.
            if let Some(violations) = report_live_gate_cycle(cycle, |line| warn!("{}", line)) {
                let halt_reason = violations.halt_reason();
                if !violations.sessions.is_empty() {
                    println!("\n=== Violating Sessions Detected ===");
                    background_display_sessions(violations.sessions, false, local_traffic, false);
                }
                if violations.vulnerability_findings > 0 {
                    println!(
                        "\nActive vulnerability findings detected: {} ({})",
                        violations.vulnerability_findings, violations.vulnerability_label
                    );
                }
                if violations.capture_stopped {
                    println!("\nThe capture this daemon was running stopped.");
                }
                if violations.capture_not_restarted {
                    println!("\nThe capture this daemon was running could not be restarted.");
                }
                if let Some(ends) = violations.capture_ended.describe() {
                    println!(
                        "\nThe capture this daemon was running ended by itself: {}.",
                        ends
                    );
                }
                println!("Live violations detected by background daemon. Attempting to cancel CI pipeline...");
                if let Err(e) = halt_ci_pipeline(&halt_reason) {
                    warn!("Live gate: the pipeline could not be cancelled: {}", e);
                    eprintln!("Failed to cancel pipeline: {}", e);
                }
                crate::exit_process(ERROR_CODE_MISMATCH);
            }
        }
    }
}

/// A start step whose order matters (`start_steps`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartStep {
    /// `--agentic-mode off`: turn agentic protection off.
    ProtectionOff,
    /// `--packet-capture`: start the capture this daemon runs.
    Capture,
}

/// The order of a daemon start's protection switch and capture start:
/// protection off first. The core's protection switch stops the capture
/// whoever started it, by design; turned off after the start, it stopped
/// this daemon's own capture, and starting it again would read as a stop to
/// the live gate's capture check. The modes that turn protection on
/// are not steps: they run later, and leave a capture running.
fn start_steps(agentic_mode: &str, packet_capture: bool) -> Vec<StartStep> {
    let mut steps = Vec::new();
    if agentic_mode == "off" {
        steps.push(StartStep::ProtectionOff);
    }
    if packet_capture {
        steps.push(StartStep::Capture);
    }
    steps
}

/// Run a daemon start's steps (`start_steps`) through `run`, in their
/// order: the daemon's start passes the step that turns protection off and
/// the one that starts its capture.
fn run_start_steps(agentic_mode: &str, packet_capture: bool, mut run: impl FnMut(StartStep)) {
    for step in start_steps(agentic_mode, packet_capture) {
        run(step);
    }
}

/// Exit non-zero, with the reason on stderr and in the log, when the
/// organization's locked protection policy refuses `--agentic-mode`
/// `agentic_mode`. The lock wins (decided 2026-09-29); before, the daemon
/// logged the refusal and ran on without the loops the operator asked for.
fn exit_if_managed_policy_refuses(agentic_mode: &str) {
    if let Some(refusal) = crate::background::agentic_mode_managed_refusal(agentic_mode) {
        error!("{}", refusal);
        eprintln!("{}", refusal);
        crate::exit_process(ERROR_CODE_PARAM);
    }
}

struct PolicyViolations {
    sessions: Vec<SessionInfoAPI>,
    /// How many of `sessions` the whitelist check found (outside the
    /// whitelist) and the blacklist check found (blacklisted). The reason of
    /// a cancel gives these counts, never the sessions: a session's command
    /// line can carry secrets.
    non_conforming: usize,
    blacklisted: usize,
    vulnerability_findings: u64,
    vulnerability_label: String,
    /// Why the whitelist check certifies nothing this cycle: a whitelist is
    /// active and the capture that evaluates it is not running, or a read
    /// it needs was not answered.
    whitelist_refusal: Option<String>,
    /// Why the blacklist check certifies nothing this cycle: the daemon
    /// holds no blacklisted session and the capture is not running (or its
    /// state was not answered), or the list was not answered.
    blacklist_refusal: Option<String>,
    /// Why the attack pattern detector's count certifies nothing this cycle
    /// (off, stalled, withheld past its budget, unreadable).
    detector_refusal: Option<String>,
    /// The capture this daemon was running stopped (`capture_check`).
    capture_stopped: bool,
    /// The capture this daemon was running does not run and could not be
    /// restarted: a start or restart of it failed (`capture_check`).
    capture_not_restarted: bool,
    /// The capture this daemon was running ended by itself on an interface
    /// (`capture_ends_check`), also when it runs again.
    capture_ended: CaptureEnded,
    /// Why a stop of the capture, a restart of it that failed, or an end of it
    /// nobody asked for cannot be told this cycle: a read was not answered.
    capture_refusal: Option<String>,
}

impl PolicyViolations {
    fn is_empty(&self) -> bool {
        self.sessions.is_empty()
            && self.vulnerability_findings == 0
            && !self.capture_stopped
            && !self.capture_not_restarted
            && self.capture_ended.is_empty()
    }

    /// The reason the loop gives the CI provider when it cancels.
    fn halt_reason(&self) -> String {
        if self.vulnerability_findings > 0 {
            "edamame_posture background daemon detected vulnerability findings".to_string()
        } else if !self.sessions.is_empty() {
            "edamame_posture background daemon detected policy violations".to_string()
        } else if let Some(ends) = self.capture_ended.describe() {
            format!(
                "edamame_posture background daemon: the capture it was running ended by itself: {}",
                ends
            )
        } else if self.capture_not_restarted {
            "edamame_posture background daemon: the capture it was running could not be restarted"
                .to_string()
        } else {
            "edamame_posture background daemon: the capture it was running stopped".to_string()
        }
    }

    /// Every check that certifies nothing this cycle, with its reason. A
    /// refusal is never read as clean, never hides the violations found
    /// alongside it, and cancels nothing by itself.
    fn refusals(&self) -> Vec<(LiveCheck, String)> {
        [
            (LiveCheck::Whitelist, &self.whitelist_refusal),
            (LiveCheck::Blacklist, &self.blacklist_refusal),
            (LiveCheck::AttackPatterns, &self.detector_refusal),
            (LiveCheck::Capture, &self.capture_refusal),
        ]
        .into_iter()
        .filter_map(|(check, refusal)| refusal.clone().map(|reason| (check, reason)))
        .collect()
    }

    /// The log line of a cancel: what each check found, as counts.
    fn cancel_reason(&self) -> String {
        let mut found = Vec::new();
        if self.non_conforming > 0 {
            found.push(format!(
                "{} session(s) outside the whitelist ({})",
                self.non_conforming,
                LiveCheck::Whitelist.label()
            ));
        }
        if self.blacklisted > 0 {
            found.push(format!(
                "{} blacklisted session(s) ({})",
                self.blacklisted,
                LiveCheck::Blacklist.label()
            ));
        }
        if self.vulnerability_findings > 0 {
            found.push(format!(
                "{} attack pattern finding(s), {} ({})",
                self.vulnerability_findings,
                self.vulnerability_label,
                LiveCheck::AttackPatterns.label()
            ));
        }
        if self.capture_stopped {
            found.push(format!(
                "the capture this daemon was running stopped ({})",
                LiveCheck::Capture.label()
            ));
        }
        if self.capture_not_restarted {
            found.push(format!(
                "the capture this daemon was running is not running and could not be restarted: a start or restart of it failed ({})",
                LiveCheck::Capture.label()
            ));
        }
        if let Some(ends) = self.capture_ended.describe() {
            found.push(format!(
                "the capture this daemon was running ended by itself: {} ({})",
                ends,
                LiveCheck::Capture.label()
            ));
        }
        format!(
            "Live gate: violations found, cancelling the pipeline: {}",
            found.join("; ")
        )
    }
}

/// The checks the live gate was started with.
#[derive(Debug, Clone, Copy)]
struct LiveGateChecks {
    whitelist: bool,
    blacklist: bool,
    findings: bool,
    /// The daemon runs its own capture (`--packet-capture`): a stop of it
    /// (`capture_check`) or an end of it nobody asked for
    /// (`capture_ends_check`) cancels.
    capture: bool,
    include_local_traffic: bool,
}

impl LiveGateChecks {
    /// The checks of a daemon started with these options: the capture
    /// check only for a daemon that runs its own capture
    /// (`--packet-capture`): without one, nothing it started can stop.
    fn of_start(
        fail_on_whitelist: bool,
        fail_on_blacklist: bool,
        fail_on_findings: bool,
        packet_capture: bool,
        local_traffic: bool,
    ) -> Self {
        LiveGateChecks {
            whitelist: fail_on_whitelist,
            blacklist: fail_on_blacklist,
            findings: fail_on_findings,
            capture: packet_capture,
            include_local_traffic: local_traffic,
        }
    }
}

/// A check of the live gate, as its log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LiveCheck {
    Whitelist,
    Blacklist,
    AttackPatterns,
    Capture,
}

impl LiveCheck {
    const ALL: [LiveCheck; 4] = [
        LiveCheck::Whitelist,
        LiveCheck::Blacklist,
        LiveCheck::AttackPatterns,
        LiveCheck::Capture,
    ];

    fn label(self) -> &'static str {
        match self {
            LiveCheck::Whitelist => "the whitelist check",
            LiveCheck::Blacklist => "the blacklist check",
            LiveCheck::AttackPatterns => "the attack pattern check",
            LiveCheck::Capture => "the capture check",
        }
    }
}

/// What a start (`background-start*`, `foreground-start`, the daemon
/// process itself, the Windows service) says of the whitelist check before
/// it starts, with `--fail-on-whitelist`: the line naming the whitelist the
/// check reads, and whether the live gate runs it (`--cancel-on-violation`);
/// nothing without `--fail-on-whitelist`. No combination refuses to start
/// (2.3.5): without `--whitelist` the check reads the whitelist the daemon
/// has loaded, and none loaded is nothing to check. Until 2.3.4 each entry
/// point refused `--fail-on-whitelist` without a name, so a whitelist set
/// later (an auto-whitelist, a custom list) was never checked live.
pub(crate) fn whitelist_check_at_start(
    fail_on_whitelist: bool,
    cancel_on_violation: bool,
    whitelist_name: &str,
) -> Option<String> {
    fail_on_whitelist.then(|| whitelist_check_start_line(cancel_on_violation, whitelist_name))
}

/// The line `whitelist_check_at_start` writes: the check reads the
/// whitelist the daemon has loaded at each check, the one `--whitelist`
/// named or one set later; the live gate runs it only with
/// `--cancel-on-violation`.
fn whitelist_check_start_line(cancel_on_violation: bool, whitelist_name: &str) -> String {
    let who = if cancel_on_violation {
        "the live gate checks"
    } else {
        "without --cancel-on-violation no live gate runs; get-sessions --fail-on-whitelist checks"
    };
    if whitelist_name.is_empty() {
        format!(
            "--fail-on-whitelist without --whitelist: {} the whitelist the daemon has loaded at each check; none is loaded yet, so there is nothing to check until one is set (set-whitelist, set-custom-whitelists)",
            who
        )
    } else {
        format!(
            "--fail-on-whitelist: {} the whitelist the daemon has loaded at each check: whitelist '{}' from the start, or the one set in its place later",
            who, whitelist_name
        )
    }
}

/// The whitelist settings of a start command's arguments
/// (`background-start`, `background-start-disconnected`,
/// `foreground-start`): the `--whitelist` name (empty: none) and
/// `--fail-on-whitelist`, which a name implies. No combination is refused:
/// the start then writes `whitelist_check_at_start`'s line.
pub(crate) fn start_whitelist_settings(sub_matches: &clap::ArgMatches) -> (String, bool) {
    let whitelist_name = sub_matches
        .get_one::<String>("whitelist")
        .map_or_else(String::new, |v| v.to_string());
    let fail_on_whitelist = sub_matches.get_flag("fail_on_whitelist") || !whitelist_name.is_empty();
    (whitelist_name, fail_on_whitelist)
}

/// What the daemon's log says of the capture check at start
/// (`capture_check`, `capture_ends_check`).
const CAPTURE_CHECK_START_LINE: &str = "Live gate: once the capture this daemon runs is seen running, a stop of it, a start or restart of it that fails, or an end of it on an interface that nobody asked for (also when it runs again) cancels the pipeline; a restart under way, one that worked and the daemon's own shutdown do not, and an interface that goes away is a warning unless it carried the default route or none is left captured";

/// The daemon's whitelist as the live gate names it.
fn describe_whitelist(active: &str) -> String {
    if active.is_empty() {
        "no whitelist: none is loaded in the daemon, so there is nothing to check until one is set"
            .to_string()
    } else if active == flodbadd::whitelists::CUSTOM_WHITELIST_NAME {
        format!(
            "the custom whitelist ('{}', set with set-custom-whitelists)",
            active
        )
    } else {
        format!("whitelist '{}' (a named list)", active)
    }
}

/// What the live gate keeps of the capture and the whitelist from one
/// cycle to the next.
#[derive(Default)]
struct LiveGateWatch {
    /// The capture ran at an earlier cycle: from then on a stop of it, or
    /// a start or restart of it that fails, cancels (`capture_check`).
    capture_seen_running: bool,
    /// How many ends of the capture nobody asked for an earlier cycle read
    /// (`capture_ends_check`). It starts at none: the capture is this
    /// process's own, and what of it ended before the gate's first cycle was
    /// not captured either.
    unasked_ends_seen: u64,
    /// The whitelist the last check read (`None` before the first read).
    whitelist_checked: Option<String>,
}

impl LiveGateWatch {
    /// The line that says which whitelist the check reads, when it is
    /// news: at the first read and whenever the daemon's list changes.
    fn whitelist_news(&mut self, active: &str) -> Option<String> {
        if self.whitelist_checked.as_deref() == Some(active) {
            return None;
        }
        let first = self.whitelist_checked.is_none();
        self.whitelist_checked = Some(active.to_string());
        Some(format!(
            "Live gate: the whitelist check {}reads {}",
            if first { "" } else { "now " },
            describe_whitelist(active)
        ))
    }
}

/// The capture check of one cycle (`LiveGateChecks::capture`).
#[derive(Debug, PartialEq)]
enum CaptureCheck {
    /// Nothing to act on: the capture runs, or it was never seen running.
    Quiet,
    /// The capture the daemon was running stopped.
    Stopped,
    /// The capture the daemon was running does not run and could not be
    /// restarted: a start or restart of it failed.
    NotRestarted,
    /// The capture's state was not answered, and whether it was stopped
    /// or could not be restarted cannot be told this cycle.
    CannotTell(String),
}

/// A stop of the capture the daemon runs, or a start or restart of it that
/// failed, read with no wait: the capture was seen running at an earlier
/// cycle and `is_capturing` reads false now. In the core only a stop clears
/// what is wanted (`is_capture_wanted`: the operator's `stop_capture`,
/// protection turned off or releasing the capture it started, a managed
/// policy); a start or restart that failed leaves it wanted (the core tries
/// it again at its next reconcile). A restart under way (an interface
/// change, the reconcile's start of a capture that died, a reload of the
/// capture record), one that worked, a filter, whitelist or blacklist change
/// and a clear of the sessions never make `is_capturing` read false, and
/// cancel nothing. A capture that dies under its record reads running until
/// the reconcile (every 300 s at most) fails to start it again: that is
/// `capture_ends_check`'s to tell. The
/// daemon's own shutdown (`background-stop`, a service stop) changes
/// neither: the gate ends with the process. A read that is not answered is
/// neither, and a capture never seen running (one that never started) arms
/// nothing.
fn capture_check(
    reads: &impl LiveSessionReads,
    watch: &mut LiveGateWatch,
    news: &mut Vec<String>,
) -> CaptureCheck {
    match reads.is_capturing() {
        Ok(true) => {
            if !watch.capture_seen_running {
                watch.capture_seen_running = true;
                news.push(
                    "Live gate: the capture runs; from now on a stop of it, a start or restart of it that fails, or an end of it that nobody asked for cancels the pipeline"
                        .to_string(),
                );
            }
            CaptureCheck::Quiet
        }
        _ if !watch.capture_seen_running => CaptureCheck::Quiet,
        Err(e) => CaptureCheck::CannotTell(format!(
            "the capture state could not be read ({}): a stop of the capture, or a restart of it that failed, cannot be told",
            e
        )),
        Ok(false) => match reads.capture_wanted() {
            Ok(false) => CaptureCheck::Stopped,
            Ok(true) => CaptureCheck::NotRestarted,
            Err(e) => CaptureCheck::CannotTell(format!(
                "the capture is not running and whether it was stopped or could not be restarted could not be read ({})",
                e
            )),
        },
    }
}

/// The ends of the daemon's capture a cycle cancels on.
#[derive(Debug, Default, PartialEq)]
struct CaptureEnded {
    ends: Vec<CaptureEndAPI>,
    /// How many more there were than the core keeps with their cause.
    untold: u64,
}

impl CaptureEnded {
    fn is_empty(&self) -> bool {
        self.ends.is_empty() && self.untold == 0
    }

    /// Each end with its interface, cause and time. `None`: there is none.
    fn describe(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut told: Vec<String> = self.ends.iter().map(describe_capture_end).collect();
        if self.untold > 0 {
            told.push(format!(
                "{} more end(s) whose cause is no longer kept",
                self.untold
            ));
        }
        Some(told.join(", "))
    }
}

fn describe_capture_end(end: &CaptureEndAPI) -> String {
    format!("on {} at {}, {}", end.interface, end.at, end.cause_text)
}

/// Whether an end of the capture nobody asked for counts as tampering: from
/// then on what the job does there is not seen. All do, but for an interface
/// that went away (a tunnel closed, an adapter removed), which has no traffic
/// left to miss: it counts when it carried the default route, or when nothing
/// is captured any more.
fn capture_end_is_tampering(end: &CaptureEndAPI) -> bool {
    match end.cause {
        CaptureEndCauseAPI::InterfaceGone => end.default_route || end.interfaces_left == 0,
        _ => true,
    }
}

/// The ends of the daemon's capture that nobody asked for since the last
/// cycle, once the capture was seen running. The core counts them, and starts
/// a capture that died again at its next reconcile: the count tells the gap
/// also when the capture runs again. `news` gets the ends that only warn.
/// `Err`: whether there was one cannot be told this cycle, and the count read
/// last is kept, so the next answer tells it.
fn capture_ends_check(
    reads: &impl LiveSessionReads,
    watch: &mut LiveGateWatch,
    news: &mut Vec<String>,
) -> Result<CaptureEnded, String> {
    if !watch.capture_seen_running {
        return Ok(CaptureEnded::default());
    }
    let run = reads.capture_run().map_err(|e| {
        format!(
            "the ends of the capture could not be read ({}): a capture that ended by itself cannot be told",
            e
        )
    })?;
    if !run.known {
        return Err(format!(
            "whether the capture ended by itself is not known: {}",
            run.unknown_reason
        ));
    }
    let new = run.unasked_ends.saturating_sub(watch.unasked_ends_seen);
    watch.unasked_ends_seen = run.unasked_ends;
    let kept = run.recent_unasked_ends;
    let told = usize::try_from(new).unwrap_or(usize::MAX).min(kept.len());
    let mut ended = CaptureEnded {
        ends: Vec::new(),
        untold: new - told as u64,
    };
    for end in kept.into_iter().rev().take(told).rev() {
        if capture_end_is_tampering(&end) {
            ended.ends.push(end);
        } else {
            news.push(format!(
                "Live gate: the capture ended {}; it did not carry the default route and {} interface(s) are still captured: nothing is cancelled",
                describe_capture_end(&end),
                end.interfaces_left
            ));
        }
    }
    Ok(ended)
}

/// One cycle's reads of the daemon: the capture state and the whitelist
/// name are read once and shared by the checks that need them, so they
/// judge one state and the whitelist the log names is the one checked.
struct CycleReads<'a, R: LiveSessionReads> {
    reads: &'a R,
    capturing: std::cell::OnceCell<Result<bool, String>>,
    whitelist_name: std::cell::OnceCell<Result<String, String>>,
}

impl<'a, R: LiveSessionReads> CycleReads<'a, R> {
    fn new(reads: &'a R) -> Self {
        Self {
            reads,
            capturing: std::cell::OnceCell::new(),
            whitelist_name: std::cell::OnceCell::new(),
        }
    }

    /// The whitelist name, if a check of this cycle read it.
    fn whitelist_name_read(&self) -> Option<&str> {
        self.whitelist_name
            .get()
            .and_then(|name| name.as_ref().ok())
            .map(String::as_str)
    }
}

impl<R: LiveSessionReads> LiveSessionReads for CycleReads<'_, R> {
    fn is_capturing(&self) -> Result<bool, String> {
        self.capturing
            .get_or_init(|| self.reads.is_capturing())
            .clone()
    }
    fn capture_wanted(&self) -> Result<bool, String> {
        self.reads.capture_wanted()
    }
    fn capture_run(&self) -> Result<CaptureRunAPI, String> {
        self.reads.capture_run()
    }
    fn whitelist_name(&self) -> Result<String, String> {
        self.whitelist_name
            .get_or_init(|| self.reads.whitelist_name())
            .clone()
    }
    fn whitelist_conformance(&self) -> Result<bool, String> {
        self.reads.whitelist_conformance()
    }
    fn lan_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        self.reads.lan_sessions()
    }
    fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        self.reads.blacklisted_sessions()
    }
}

/// What each live-gate check could not certify, logged as news: when a
/// refusal starts, when its reason changes, and once when it ends; never
/// every cycle. A reason that differs only in a duration (a wait that
/// grows) is the same reason (`reason_shape`).
#[derive(Default)]
struct RefusalLog {
    current: std::collections::BTreeMap<LiveCheck, String>,
}

impl RefusalLog {
    /// The lines this cycle's refusals are news for.
    fn note(&mut self, refusals: &[(LiveCheck, String)]) -> Vec<String> {
        let mut lines = Vec::new();
        for check in LiveCheck::ALL {
            let now = refusals
                .iter()
                .find(|(refused, _)| *refused == check)
                .map(|(_, reason)| reason);
            match (self.current.get(&check), now) {
                (None, Some(reason)) => lines.push(format!(
                    "Live gate: {} certifies nothing: {}",
                    check.label(),
                    reason
                )),
                (Some(before), Some(reason)) if reason_shape(before) != reason_shape(reason) => {
                    lines.push(format!(
                        "Live gate: {} still certifies nothing, now: {}",
                        check.label(),
                        reason
                    ))
                }
                (Some(_), None) => {
                    lines.push(format!("Live gate: {} certifies again", check.label()))
                }
                _ => {}
            }
            match now {
                Some(reason) => {
                    self.current.insert(check, reason.clone());
                }
                None => {
                    self.current.remove(&check);
                }
            }
        }
        lines
    }
}

/// The time units a duration in a refusal is written with.
const DURATION_UNITS: [&str; 14] = [
    "ms", "s", "sec", "secs", "second", "seconds", "m", "min", "mins", "minute", "minutes", "h",
    "hour", "hours",
];

/// A reason with each duration ("130s", "5 minutes") read as `#` and its
/// unit: "withheld for 130s" and "withheld for 140s" are the same refusal,
/// a wait that grows on its own. Every other number is kept: another OS
/// error code, port or whitelist name is another reason.
fn reason_shape(reason: &str) -> String {
    let chars: Vec<char> = reason.chars().collect();
    let mut shape = String::with_capacity(reason.len());
    let mut i = 0;
    while i < chars.len() {
        let starts_number =
            chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_alphanumeric());
        if !starts_number {
            shape.push(chars[i]);
            i += 1;
            continue;
        }
        let mut number_end = i;
        while number_end < chars.len()
            && (chars[number_end].is_ascii_digit()
                || (chars[number_end] == '.'
                    && number_end + 1 < chars.len()
                    && chars[number_end + 1].is_ascii_digit()))
        {
            number_end += 1;
        }
        let mut unit_start = number_end;
        if unit_start < chars.len() && chars[unit_start] == ' ' {
            unit_start += 1;
        }
        let mut unit_end = unit_start;
        while unit_end < chars.len() && chars[unit_end].is_ascii_alphabetic() {
            unit_end += 1;
        }
        let unit: String = chars[unit_start..unit_end].iter().collect();
        let bounded = unit_end == chars.len() || !chars[unit_end].is_alphanumeric();
        if bounded && DURATION_UNITS.contains(&unit.as_str()) {
            shape.push('#');
            shape.extend(&chars[number_end..unit_end]);
            i = unit_end;
        } else {
            shape.extend(&chars[i..number_end]);
            i = number_end;
        }
    }
    shape
}

/// One live-gate check: the violations to act on, what the gate now
/// watches (`news`: the capture seen running, the whitelist it reads) and
/// the refusals to log (`RefusalLog`).
struct LiveGateCycle {
    violations: PolicyViolations,
    news: Vec<String>,
    log: Vec<String>,
}

fn live_gate_cycle(
    reads: &impl LiveSessionReads,
    findings: impl FnOnce() -> Result<(u64, String), String>,
    checks: &LiveGateChecks,
    refusal_log: &mut RefusalLog,
    watch: &mut LiveGateWatch,
) -> LiveGateCycle {
    let reads = CycleReads::new(reads);
    let mut news = Vec::new();
    let (capture, ends) = if checks.capture {
        let state = capture_check(&reads, watch, &mut news);
        (state, capture_ends_check(&reads, watch, &mut news))
    } else {
        (CaptureCheck::Quiet, Ok(CaptureEnded::default()))
    };
    let mut violations = collect_policy_violations(&reads, findings, checks);
    match capture {
        CaptureCheck::Quiet => {}
        CaptureCheck::Stopped => violations.capture_stopped = true,
        CaptureCheck::NotRestarted => violations.capture_not_restarted = true,
        CaptureCheck::CannotTell(reason) => violations.capture_refusal = Some(reason),
    }
    match ends {
        Ok(ended) => violations.capture_ended = ended,
        // The state's own refusal says it already: one line for one cause.
        Err(reason) => {
            violations.capture_refusal.get_or_insert(reason);
        }
    }
    if checks.whitelist {
        if let Some(line) = reads
            .whitelist_name_read()
            .and_then(|active| watch.whitelist_news(active))
        {
            news.push(line);
        }
    }
    let log = refusal_log.note(&violations.refusals());
    LiveGateCycle {
        violations,
        news,
        log,
    }
}

/// Writes a cycle's lines through `log` (the daemon's `warn!`), and returns
/// the violations the loop cancels on, after writing the cancel's reason
/// (`PolicyViolations::cancel_reason`). `None`: nothing to cancel on.
fn report_live_gate_cycle(
    cycle: LiveGateCycle,
    mut log: impl FnMut(&str),
) -> Option<PolicyViolations> {
    for line in cycle.news.iter().chain(&cycle.log) {
        log(line);
    }
    if cycle.violations.is_empty() {
        return None;
    }
    log(&cycle.violations.cancel_reason());
    Some(cycle.violations)
}

/// What the live gate's session checks read from the daemon: its RPC
/// server in the daemon, a fake in the tests.
trait LiveSessionReads {
    fn is_capturing(&self) -> Result<bool, String>;
    /// Whether the capture is still wanted (`is_capture_wanted`): with
    /// `is_capturing` false, it tells a stop (false) from a start or
    /// restart that failed (true), which the core tries again.
    fn capture_wanted(&self) -> Result<bool, String>;
    /// What of the capture ended by itself, and how often
    /// (`get_capture_run`).
    fn capture_run(&self) -> Result<CaptureRunAPI, String>;
    fn whitelist_name(&self) -> Result<String, String>;
    fn whitelist_conformance(&self) -> Result<bool, String>;
    fn lan_sessions(&self) -> Result<Vec<SessionInfoAPI>, String>;
    fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String>;
}

/// The daemon's own RPC server.
struct DaemonRpc;

impl LiveSessionReads for DaemonRpc {
    fn is_capturing(&self) -> Result<bool, String> {
        rpc_is_capturing(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn capture_wanted(&self) -> Result<bool, String> {
        rpc_is_capture_wanted(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn capture_run(&self) -> Result<CaptureRunAPI, String> {
        rpc_get_capture_run(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn whitelist_name(&self) -> Result<String, String> {
        rpc_get_whitelist_name(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn whitelist_conformance(&self) -> Result<bool, String> {
        rpc_get_whitelist_conformance(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn lan_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        rpc_get_lan_sessions(
            true,
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map(|lan| lan.sessions)
        .map_err(|e| e.to_string())
    }

    fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        rpc_get_blacklisted_sessions(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }
}

/// The live gate's session checks: the sessions that break the active
/// whitelist or reach a blacklisted destination, and why a check
/// certifies nothing this cycle.
#[derive(Debug, Default)]
struct SessionChecks {
    sessions: Vec<SessionInfoAPI>,
    non_conforming: usize,
    blacklisted: usize,
    whitelist_refusal: Option<String>,
    blacklist_refusal: Option<String>,
}

/// Fails closed, as `get-sessions` does, each check on its own: a read the
/// daemon did not answer is a refusal of the check that needed it, never
/// of the others. The blacklisted sessions are read whatever the capture
/// (on, off, or its state unanswered): the daemon keeps those it saw when
/// the capture stops, and a session it holds is a violation; only "none"
/// needs a running capture. The whitelist check refuses without a capture
/// (`whitelist_gate`): the daemon serves no whitelist state then.
fn collect_session_violations(
    reads: &impl LiveSessionReads,
    fail_on_whitelist: bool,
    fail_on_blacklist: bool,
    include_local_traffic: bool,
) -> SessionChecks {
    let mut checks = SessionChecks::default();
    if !fail_on_whitelist && !fail_on_blacklist {
        return checks;
    }
    let capturing = reads.is_capturing();

    if fail_on_whitelist {
        match whitelist_violations(reads, &capturing, include_local_traffic) {
            Ok(non_conforming) => {
                checks.non_conforming = non_conforming.len();
                checks.sessions.extend(non_conforming);
            }
            Err(refusal) => checks.whitelist_refusal = Some(refusal),
        }
    }

    if fail_on_blacklist {
        match reads.blacklisted_sessions() {
            Ok(mut blacklisted) => {
                if !include_local_traffic {
                    blacklisted = filter_global_sessions(blacklisted);
                }
                if !blacklisted.is_empty() {
                    checks.blacklisted = blacklisted.len();
                    checks.sessions.extend(blacklisted);
                } else {
                    match &capturing {
                        Ok(true) => {}
                        Ok(false) => {
                            checks.blacklist_refusal =
                                Some(crate::background::capture_off_refusal("blacklisted", None))
                        }
                        Err(e) => {
                            checks.blacklist_refusal = Some(format!(
                                "the capture state could not be read ({}): no blacklisted session is known, but none can be ruled out",
                                e
                            ))
                        }
                    }
                }
            }
            Err(e) => {
                checks.blacklist_refusal = Some(format!(
                    "the blacklisted sessions could not be read ({}): none can be ruled out",
                    e
                ))
            }
        }
    }

    checks
}

/// The whitelist check of one cycle: the sessions outside the active
/// whitelist (none when no whitelist is active), or why it certifies
/// nothing.
fn whitelist_violations(
    reads: &impl LiveSessionReads,
    capturing: &Result<bool, String>,
    include_local_traffic: bool,
) -> Result<Vec<SessionInfoAPI>, String> {
    let active_whitelist = reads.whitelist_name().map_err(|e| {
        format!(
            "the active whitelist could not be read ({}): conformance cannot be certified",
            e
        )
    })?;
    let capturing = match capturing {
        Ok(capturing) => *capturing,
        // No whitelist active: nothing to check, whatever the capture.
        Err(_) if active_whitelist.is_empty() => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "whitelist '{}' is active but the capture state could not be read ({}): conformance cannot be certified",
                active_whitelist, e
            ))
        }
    };
    match crate::background::whitelist_gate(&active_whitelist, capturing) {
        crate::background::WhitelistGate::NothingToCheck => Ok(Vec::new()),
        crate::background::WhitelistGate::CannotCertify(reason) => Err(reason),
        crate::background::WhitelistGate::Check => {
            let conforming = reads.whitelist_conformance().map_err(|e| {
                format!(
                    "the daemon did not answer the whitelist check ({}): conformance cannot be certified",
                    e
                )
            })?;
            if conforming {
                return Ok(Vec::new());
            }
            let mut sessions = reads.lan_sessions().map_err(|e| {
                format!(
                    "the sessions outside whitelist '{}' could not be read ({}): conformance cannot be certified",
                    active_whitelist, e
                )
            })?;
            if !include_local_traffic {
                sessions = filter_global_sessions(sessions);
            }
            Ok(sessions
                .into_iter()
                .filter(|session| session.is_whitelisted != WhiteListStateAPI::Conforming)
                .collect())
        }
    }
}

/// The session checks, then the attack pattern findings, which are read in
/// process: they run whatever the session reads answered.
fn collect_policy_violations(
    reads: &impl LiveSessionReads,
    findings: impl FnOnce() -> Result<(u64, String), String>,
    checks: &LiveGateChecks,
) -> PolicyViolations {
    let sessions = collect_session_violations(
        reads,
        checks.whitelist,
        checks.blacklist,
        checks.include_local_traffic,
    );

    let mut vulnerability_findings = 0u64;
    let mut vulnerability_label = "HIGH/CRITICAL severity".to_string();
    let mut detector_refusal = None;
    if checks.findings {
        match findings() {
            Ok((count, label)) => {
                vulnerability_findings = count;
                vulnerability_label = label;
            }
            Err(refusal) => detector_refusal = Some(refusal),
        }
    }

    PolicyViolations {
        sessions: sessions.sessions,
        non_conforming: sessions.non_conforming,
        blacklisted: sessions.blacklisted,
        vulnerability_findings,
        vulnerability_label,
        whitelist_refusal: sessions.whitelist_refusal,
        blacklist_refusal: sessions.blacklist_refusal,
        detector_refusal,
        capture_stopped: false,
        capture_not_restarted: false,
        capture_ended: CaptureEnded::default(),
        capture_refusal: None,
    }
}

/// What the live gate keeps from one policy cycle to the next.
#[derive(Default)]
struct LiveGateState {
    /// Older findings already logged: each is reported once, not every cycle.
    reported_older: std::collections::HashSet<String>,
    /// The last split (how many findings count) and the detector status it was
    /// made from: the findings are listed again only once the counts or the
    /// last tick moved, not every 10 s while old findings stay active.
    last_split: Option<(String, u64)>,
}

/// Alertable attack pattern findings for the live gate, with the label to
/// print, or why the detector's count certifies nothing this cycle. Only
/// findings first seen since `gate_since` count; the older ones are logged
/// once each and never dismissed.
fn attack_pattern_findings_for_gate(
    gate_since: &crate::gate_scope::GateSince,
    live_gate: &mut LiveGateState,
) -> Result<(u64, String), String> {
    let status = edamame_core::api::api_agentic::get_attack_pattern_detector_status();
    let status_json: serde_json::Value = serde_json::from_str(&status)
        .map_err(|e| format!("Error parsing vulnerability detector status: {}", e))?;

    if let Some(error) = status_json.get("error").and_then(|value| value.as_str()) {
        return Err(format!(
            "Error getting vulnerability detector status: {}",
            error
        ));
    }

    // Liveness before counting: a detector that is off, or whose ticker
    // died (`running: true`, a frozen `last_run`), reports zero findings,
    // which reads exactly like a clean host. The gate cannot certify what
    // nobody observed, so fail closed.
    if let Some(refusal) = crate::background::attack_pattern_gate_refusal(&status_json) {
        return Err(refusal);
    }
    // G-46 (decided 2026-09-13): a withheld tick (LLM did not answer in
    // `llm` mode) is tolerated for one detector interval with a 120 s
    // floor, then fails the policy closed. This path runs on every policy
    // cycle, so the wait is a timestamp, not a sleep.
    if crate::background::adjudication_is_withheld(&status_json) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let since = match WITHHELD_SINCE_EPOCH.load(std::sync::atomic::Ordering::Relaxed) {
            0 => {
                WITHHELD_SINCE_EPOCH.store(now, std::sync::atomic::Ordering::Relaxed);
                now
            }
            since => since,
        };
        let budget_secs = status_json
            .get("interval_secs")
            .and_then(|value| value.as_u64())
            .unwrap_or(60)
            .max(120) as i64;
        if now - since > budget_secs {
            return Err(format!(
                "Attack pattern detector adjudication withheld for {}s (adjudication_status={}); its zero findings certify nothing",
                now - since,
                status_json
                    .get("adjudication_status")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?")
            ));
        }
    } else {
        WITHHELD_SINCE_EPOCH.store(0, std::sync::atomic::Ordering::Relaxed);
    }
    let alertable = match status_json
        .get("active_alertable_findings")
        .and_then(|value| value.as_u64())
    {
        Some(alertable) => alertable,
        None => {
            return Ok((
                status_json
                    .get("active_findings")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(0),
                "all severities (legacy daemon)".to_string(),
            ))
        }
    };
    if alertable == 0 {
        live_gate.last_split = None;
        return Ok((0, "HIGH/CRITICAL severity".to_string()));
    }

    // Split by first detection. Whatever cannot be told apart counts.
    let since_text = gate_since.since.to_rfc3339();
    let label = format!(
        "HIGH/CRITICAL severity, first seen since {} ({})",
        since_text, gate_since.origin
    );
    let split_key = format!(
        "{}|{}|{}",
        alertable,
        status_json
            .get("active_findings")
            .map(|v| v.to_string())
            .unwrap_or_default(),
        status_json
            .get("last_run")
            .map(|v| v.to_string())
            .unwrap_or_default()
    );
    if let Some((key, current)) = &live_gate.last_split {
        if *key == split_key {
            return Ok((*current, label));
        }
    }
    let listing = edamame_core::api::api_agentic::get_attack_pattern_findings();
    let scoped = match crate::gate_scope::scope_findings(&listing, gate_since.since) {
        Some(scoped) if scoped.alertable() > 0 => scoped,
        _ => {
            warn!(
                "Live gate: the detector reports {} active HIGH/CRITICAL finding(s) the findings listing cannot date; every one counts",
                alertable
            );
            live_gate.last_split = None;
            return Ok((alertable, "HIGH/CRITICAL severity".to_string()));
        }
    };
    for older in &scoped.older {
        if live_gate.reported_older.insert(older.finding_key.clone()) {
            warn!(
                "Live gate: attack pattern finding from before {} ({}): {}. It does not cancel the pipeline and stays in the history until dismissed.",
                since_text,
                gate_since.origin,
                older.describe()
            );
        }
    }
    for current in &scoped.current {
        info!("Live gate: {}", current.describe());
    }
    let current = scoped.current.len() as u64;
    live_gate.last_split = Some((split_key, current));
    Ok((current, label))
}

/// Unix seconds of the first policy cycle that saw a withheld adjudication;
/// 0 when the latest tick was adjudicated or published. Lock-free on purpose:
/// the policy check must not be able to wedge on its own bookkeeping.
static WITHHELD_SINCE_EPOCH: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// The cancellation hook is the CI's own code (its script, `gh`, `curl`):
/// it runs with the PATH the CI started posture with, found in that PATH,
/// where posture as root otherwise runs with the system one
/// (`system_path`). Not root, or on Windows, the inherited PATH is that
/// PATH already.
fn with_caller_path(command: &mut std::process::Command) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(path) = crate::system_path::caller_path() {
        command.env("PATH", path);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = command;
}

fn halt_ci_pipeline(reason: &str) -> Result<(), String> {
    // The CI's own script first: it carries the CI's environment, tokens
    // included, so none is passed to the daemon. Posture runs it only when it
    // is the CI's file (`cancel_script`).
    match crate::cancel_script::find() {
        crate::cancel_script::CancelScript::Trusted(script) => {
            info!(
                "Using external cancellation script: {} (reason: {})",
                script.path().display(),
                reason
            );

            let mut command = script.command(reason);
            with_caller_path(&mut command);
            let status = command
                .status()
                .map_err(|e| format!("Failed to execute cancellation script: {}", e))?;
            drop(script);

            if status.success() {
                info!("Pipeline cancelled successfully via script");
                return Ok(());
            } else {
                return Err(format!(
                    "Cancellation script failed (exit code = {:?})",
                    status.code()
                ));
            }
        }
        crate::cancel_script::CancelScript::Refused(path, why) => {
            warn!(
                "Not running the cancellation script {}: {}; using built-in logic",
                path.display(),
                why
            );
        }
        crate::cancel_script::CancelScript::Absent(path) => {
            info!(
                "No cancellation script found at {}, using built-in logic",
                path.display()
            );
        }
        crate::cancel_script::CancelScript::NoPath => {
            info!(
                "No cancellation script ({} and HOME are unset), using built-in logic",
                crate::cancel_script::CANCEL_SCRIPT_ENV
            );
        }
    }

    // Fallback to built-in cancellation logic
    if env::var("GITHUB_ACTIONS").is_ok() {
        let run_id = env::var("GITHUB_RUN_ID")
            .map_err(|_| "GITHUB_RUN_ID environment variable not set".to_string())?;
        let repo = env::var("GITHUB_REPOSITORY")
            .map_err(|_| "GITHUB_REPOSITORY environment variable not set".to_string())?;

        info!(
            "Attempting to cancel GitHub Actions run {} for repo {} (reason: {})",
            run_id, repo, reason
        );

        // Check for GitHub token from file first (more secure), then environment variable
        let gh_token = if let Ok(token_file) = env::var("GH_TOKEN_FILE") {
            match std::fs::read_to_string(&token_file) {
                Ok(token) => {
                    info!("Using GitHub token from secure file: {}", token_file);
                    Some(token.trim().to_string())
                }
                Err(e) => {
                    warn!("GH_TOKEN_FILE specified but couldn't read file: {}", e);
                    env::var("GH_TOKEN").ok()
                }
            }
        } else {
            env::var("GH_TOKEN").ok()
        };

        let mut cmd = std::process::Command::new("gh");
        cmd.args(["run", "cancel", &run_id, "--repo", &repo]);
        with_caller_path(&mut cmd);

        // Set GH_TOKEN environment variable for gh CLI if we found a token
        if let Some(token) = gh_token {
            cmd.env("GH_TOKEN", token);
        } else {
            warn!("No GitHub token found (GH_TOKEN_FILE or GH_TOKEN). Cancellation may fail if authentication is required.");
        }

        let status = cmd
            .status()
            .map_err(|e| format!("Failed to execute 'gh' command: {}", e))?;

        if status.success() {
            info!("GitHub Actions run cancelled successfully");
        } else {
            return Err(format!(
                "Failed to cancel GitHub Actions run (exit code = {:?})",
                status.code()
            ));
        }
    } else if env::var("GITLAB_CI").is_ok() {
        let project_id = env::var("CI_PROJECT_ID")
            .map_err(|_| "CI_PROJECT_ID environment variable not set".to_string())?;
        let pipeline_id = env::var("CI_PIPELINE_ID")
            .map_err(|_| "CI_PIPELINE_ID environment variable not set".to_string())?;
        let token = env::var("GITLAB_TOKEN")
            .map_err(|_| "GITLAB_TOKEN environment variable not set".to_string())?;
        let header = gitlab_token_header(&token)?;

        info!(
            "Attempting to cancel GitLab pipeline {} for project {} (reason: {})",
            pipeline_id, project_id, reason
        );

        let url = format!(
            "https://gitlab.com/api/v4/projects/{}/pipelines/{}/cancel",
            project_id, pipeline_id
        );

        cancel_gitlab_pipeline(std::ffi::OsStr::new("curl"), &url, &header)?;
        info!("GitLab pipeline cancelled successfully");
    } else {
        info!(
            "Pipeline cancellation requested (reason: {}), but no supported CI environment detected.",
            reason
        );
    }

    Ok(())
}

/// The `PRIVATE-TOKEN` header line for the GitLab API, which curl reads from
/// its standard input (`-H @-`, curl 7.55 and later). A token holding a line
/// break would add a header of its own: refused.
fn gitlab_token_header(token: &str) -> Result<String, String> {
    let token = token.trim();
    if token.is_empty() {
        return Err("GITLAB_TOKEN environment variable is empty".to_string());
    }
    if token.contains(['\r', '\n']) {
        return Err("GITLAB_TOKEN holds a line break".to_string());
    }
    Ok(format!("PRIVATE-TOKEN: {token}\n"))
}

/// Cancel the GitLab pipeline at `url` with curl (`program`), the token's
/// `header` on its standard input. A curl too old to read headers from its
/// standard input is refused before anything is sent: it would send the
/// request without the token. An HTTP error (a refused or unknown token, a
/// pipeline already finished) is a failure (`--fail`, curl's exit 22), never
/// logged as a cancellation.
fn cancel_gitlab_pipeline(
    program: &std::ffi::OsStr,
    url: &str,
    header: &str,
) -> Result<(), String> {
    let mut version = std::process::Command::new(program);
    version
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .env_remove("GITLAB_TOKEN");
    with_caller_path(&mut version);
    let output = version
        .output()
        .map_err(|e| format!("Failed to execute 'curl --version': {}", e))?;
    curl_reads_headers_from_stdin(&String::from_utf8_lossy(&output.stdout))?;

    let mut curl = gitlab_cancel_curl(program, url);
    with_caller_path(&mut curl);
    let status = run_with_header_on_stdin(curl, header)
        .map_err(|e| format!("Failed to execute 'curl' command: {}", e))?;
    match status.code() {
        _ if status.success() => Ok(()),
        Some(22) => Err(
            "Failed to cancel GitLab pipeline: the GitLab API answered with an HTTP error \
             (exit code = 22)"
                .to_string(),
        ),
        code => Err(format!(
            "Failed to cancel GitLab pipeline (exit code = {:?})",
            code
        )),
    }
}

/// curl reads header lines from a file, `-` for its standard input, since
/// 7.55.0. `version_output` is what `curl --version` printed: anything
/// else than a curl of at least that version is refused, with the reason.
fn curl_reads_headers_from_stdin(version_output: &str) -> Result<(), String> {
    let version = version_output
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("curl "))
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or_else(|| {
            "'curl --version' did not name a curl version: the GitLab cancel is not sent"
                .to_string()
        })?;
    let mut parts = version.split('.').map(|part| {
        part.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
    });
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (7, 55) => Ok(()),
        (Some(Ok(_)), Some(Ok(_))) => Err(format!(
            "curl {version} cannot read the GitLab token from its standard input (7.55 or later \
             is needed): the GitLab cancel is not sent"
        )),
        _ => Err(format!(
            "curl version {version:?} could not be read: the GitLab cancel is not sent"
        )),
    }
}

/// curl's command for the GitLab pipeline cancellation: the headers come
/// from its standard input ([`gitlab_token_header`]), an HTTP error is a
/// failure (`-f`), and curl does not inherit the token's variable.
fn gitlab_cancel_curl(program: &std::ffi::OsStr, url: &str) -> std::process::Command {
    let mut curl = std::process::Command::new(program);
    curl.args(["-s", "-S", "-f", "-X", "POST", "-H", "@-", url])
        .env_remove("GITLAB_TOKEN");
    curl
}

/// Run `command` with `header` on its standard input, closed after it.
fn run_with_header_on_stdin(
    mut command: std::process::Command,
    header: &str,
) -> std::io::Result<std::process::ExitStatus> {
    use std::io::Write;
    command.stdin(std::process::Stdio::piped());
    let mut child = command.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A program that exited before reading reports it in its status.
        let _ = stdin.write_all(header.as_bytes());
    }
    child.wait()
}

pub fn is_background_process_running() -> bool {
    match rpc_get_core_info(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => true,
        Err(_) => false,
    }
}

pub fn background_start(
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
    agentic_mode: String,
    agentic_provider: Option<String>,
    agentic_interval: u64,
) {
    if let Some(line) =
        whitelist_check_at_start(fail_on_whitelist, cancel_on_violation, &whitelist_name)
    {
        eprintln!("{}", line);
    }

    // The daemon would refuse the mode and exit once detached, where nobody
    // sees it: check the organization's lock here, so this command fails.
    exit_if_managed_policy_refuses(&agentic_mode);

    // Show core version
    base_get_core_version();

    // Show core info
    base_get_core_info();

    // Check if the background process is already running
    if is_background_process_running() {
        eprintln!("Core services are already running.");
        std::process::exit(1);
    }

    let whitelist_display = if whitelist_name.is_empty() {
        "<none>"
    } else {
        whitelist_name.as_str()
    };

    println!("Starting background process with provided parameters, user: {}, domain: {}, device_id: {}, lan_scanning: {}, packet_capture: {}, whitelist_name: {}, fail_on_whitelist: {}, fail_on_blacklist: {}, fail_on_findings: {}, cancel_on_violation: {}, local_traffic: {}, agentic_mode: {}, agentic_interval: {}s",
             user, domain, device_id, lan_scanning, packet_capture, whitelist_display, fail_on_whitelist, fail_on_blacklist, fail_on_findings, cancel_on_violation, local_traffic, agentic_mode, agentic_interval);
    // The daemon says it in its log; here it is seen.
    if let Some(line) = crate::report_opt_outs::notice_at_start() {
        println!("{}", line);
    }
    for line in crate::ai_export::notice_at_start() {
        println!("{}", line);
    }

    #[cfg(unix)]
    {
        // The `background-process` arguments (the PIN slot stays, empty: the
        // PIN travels in the environment).
        let daemon_args = [
            user,
            domain,
            String::new(),
            device_id,
            lan_scanning.to_string(),
            packet_capture.to_string(),
            whitelist_name,
            fail_on_whitelist.to_string(),
            fail_on_blacklist.to_string(),
            fail_on_findings.to_string(),
            cancel_on_violation.to_string(),
            local_traffic.to_string(),
            agentic_mode,
            agentic_provider.unwrap_or_else(|| "none".to_string()),
            agentic_interval.to_string(),
        ];
        match spawn_daemon_supervisor(&pin, &daemon_args) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Error daemonizing: {}", e);
                std::process::exit(1);
            }
        }
    }

    #[cfg(windows)]
    {
        use widestring::U16CString;
        use windows::core::PWSTR;
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::System::Threading::{
            CreateProcessW, CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, PROCESS_INFORMATION,
            STARTF_USESTDHANDLES, STARTUPINFOW,
        };

        let exe = std::env::current_exe()
            .expect("Failed to get current executable path")
            .display()
            .to_string();
        // The PIN travels in the environment the child inherits
        // (CreateProcessW with no explicit block), not on its command line,
        // which any account can read and which is printed below. Always set,
        // so a disconnected start never inherits a caller's EDAMAME_PIN.
        std::env::set_var("EDAMAME_PIN", &pin);

        // Format the command line string, we must quote all strings
        // Must match the 17-arg format expected by background-process handler
        // (the PIN slot stays, empty)
        let cmd = format!(
            "\"{}\" background-process \"{}\" \"{}\" \"\" \"{}\" {} {} \"{}\" {} {} {} {} {} \"{}\" \"{}\" {}",
            exe,
            user,
            domain,
            device_id,
            lan_scanning.to_string(),
            packet_capture.to_string(),
            whitelist_name,
            fail_on_whitelist.to_string(),
            fail_on_blacklist.to_string(),
            fail_on_findings.to_string(),
            cancel_on_violation.to_string(),
            local_traffic.to_string(),
            agentic_mode,
            agentic_provider.as_deref().unwrap_or("none"),
            agentic_interval.to_string()
        );

        // Add CREATE_NEW_CONSOLE and CREATE_NO_WINDOW flags
        let creation_flags = CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
        let mut process_information = PROCESS_INFORMATION::default();
        let startup_info = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: INVALID_HANDLE_VALUE,
            hStdOutput: INVALID_HANDLE_VALUE,
            hStdError: INVALID_HANDLE_VALUE,
            ..Default::default()
        };

        println!("Command: {}", cmd);

        let mut cmd = U16CString::from_str(cmd).unwrap();
        let cmd_pwstr = PWSTR::from_raw(cmd.as_mut_ptr());

        match unsafe {
            CreateProcessW(
                PWSTR::null(),            // lpApplicationName
                Some(cmd_pwstr),          // lpCommandLine
                None,                     // lpProcessAttributes
                None,                     // lpThreadAttributes
                false,                    // bInheritHandles
                creation_flags,           // dwCreationFlags
                None,                     // lpEnvironment
                PWSTR::null(),            // lpCurrentDirectory
                &startup_info,            // lpStartupInfo
                &mut process_information, // lpProcessInformation
            )
        } {
            Ok(_) => {
                println!(
                    "Background process ({}) launched",
                    process_information.dwProcessId
                );

                // In order to debug the launched process, uncomment this
                //unsafe { WaitForSingleObject(process_information.hProcess, INFINITE); }
                //let mut exit_code: u32 = 0;
                //unsafe { GetExitCodeProcess(process_information.hProcess, &mut exit_code); }
                //println!("exitcode: {}", exit_code);

                unsafe {
                    let _ = CloseHandle(process_information.hProcess);
                    let _ = CloseHandle(process_information.hThread);
                }
            }
            Err(e) => {
                eprintln!("Failed to create background process ({:?})", e);
                std::process::exit(1)
            }
        }
    }
}

/// Internal command line of the detached supervisor `background-start`
/// spawns on Unix: `edamame_posture background-supervisor <background-process
/// arguments>`. Read from the raw arguments like `background-process`, not a
/// clap subcommand.
#[cfg(unix)]
pub const DAEMON_SUPERVISOR_COMMAND: &str = "background-supervisor";
/// The supervisor's pid file: created owner-only (0600), locked and filled
/// with its pid by the supervisor, which holds the lock for its lifetime: a
/// second supervisor started meanwhile fails. Nothing else reads it.
///
/// Root keeps it in the system's root-owned run directory
/// ([`ROOT_PID_DIRECTORY`]); any other account in its own runtime directory
/// on Linux when it has one, else in its temporary directory, under a name
/// that carries its uid ([`daemon_pid_file_for`]). The name differs from the
/// OpenRC script's own `/run/edamame_posture.pid`
/// (`alpine/edamame_posture.init`).
#[cfg(unix)]
const DAEMON_PID_FILE_NAME: &str = "edamame_posture_supervisor";
/// Root-owned and writable by root alone (macOS: `root:daemon`, group
/// writable by system accounts only).
#[cfg(all(unix, target_os = "linux"))]
const ROOT_PID_DIRECTORY: &str = "/run";
#[cfg(all(unix, not(target_os = "linux")))]
const ROOT_PID_DIRECTORY: &str = "/var/run";
/// Root's pid directory in the temporary directory where the system has no
/// [`ROOT_PID_DIRECTORY`] (a container image without `/run`): created 0700,
/// and used only while it is root's alone ([`ensure_private_directory`]).
#[cfg(unix)]
const ROOT_FALLBACK_PID_DIRECTORY: &str = "edamame_posture-root";
#[cfg(unix)]
const DAEMON_WORKING_DIRECTORY: &str = "/tmp";
#[cfg(unix)]
const DAEMON_UMASK: libc::mode_t = 0o027;

/// As root, the launcher and the supervisor run with the system PATH
/// (`system_path`); the caller's goes to the process they start, for the
/// cancellation hook only.
#[cfg(unix)]
fn pass_caller_path(command: &mut std::process::Command) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(path) = crate::system_path::caller_path() {
        command.env(crate::system_path::CALLER_PATH_ENV, path);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = command;
}

/// Detach the daemon from the launcher: spawn the supervisor (see
/// [`detach`]) and do not wait for it: the launcher exits at once and the
/// supervisor is reparented.
///
/// Spawned, not forked: the launcher already runs the core's threads, and a
/// forked copy of a multi-threaded process may only make async-signal-safe
/// calls until it execs. The daemonize crate forked twice and then ran Rust
/// code (the pid file, `Command`) in the copy.
#[cfg(unix)]
fn spawn_daemon_supervisor(pin: &str, daemon_args: &[String]) -> std::io::Result<()> {
    let mut supervisor = std::process::Command::new(std::env::current_exe()?);
    supervisor
        .arg(DAEMON_SUPERVISOR_COMMAND)
        .args(daemon_args)
        // The PIN travels in the environment, not in argv (visible to every
        // account through ps); always set, so a disconnected start never
        // inherits a caller's EDAMAME_PIN.
        .env("EDAMAME_PIN", pin);
    pass_caller_path(&mut supervisor);
    detach(&mut supervisor);
    supervisor.spawn().map(|_| ())
}

/// Make `command` start detached: in a new session (`setsid` in the child,
/// before exec: a new session and process group, no controlling terminal), in
/// /tmp, with umask 027 and no standard input. Its stdout and stderr stay the
/// caller's: the supervisor moves them to /dev/null once it holds the pid
/// file lock, so a lock error still reaches whoever ran `background-start`.
#[cfg(unix)]
fn detach(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    command
        .current_dir(DAEMON_WORKING_DIRECTORY)
        .stdin(std::process::Stdio::null());
    // SAFETY: the closure runs between fork and exec, where only
    // async-signal-safe calls are allowed: setsid(2) and umask(2) are.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(DAEMON_UMASK);
            Ok(())
        });
    }
}

/// The supervisor `spawn_daemon_supervisor` starts: runs `background-process`
/// with `daemon_args` under [`supervise`]. Never returns.
#[cfg(unix)]
pub fn run_daemon_supervisor(daemon_args: &[String]) -> ! {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("Error daemonizing: {}", e);
            std::process::exit(1);
        }
    };
    let mut daemon = std::process::Command::new(exe);
    daemon.arg("background-process").args(daemon_args);
    pass_caller_path(&mut daemon);
    let pid_file = match daemon_pid_file() {
        Ok(pid_file) => pid_file,
        Err(e) => {
            eprintln!("Error daemonizing: {}", e);
            std::process::exit(1);
        }
    };
    std::process::exit(supervise(&pid_file, &mut daemon))
}

/// The pid file of a supervisor of this process's effective account. For
/// root on a system without [`ROOT_PID_DIRECTORY`], its directory in the
/// temporary directory is made first, or refused when another account
/// holds the name.
#[cfg(unix)]
fn daemon_pid_file() -> Result<std::path::PathBuf, String> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let run_directory_exists = std::path::Path::new(ROOT_PID_DIRECTORY).is_dir();
    let pid_file = daemon_pid_file_for(
        euid,
        user_runtime_dir().as_deref(),
        &std::env::temp_dir(),
        run_directory_exists,
    );
    if euid == 0 && !run_directory_exists {
        if let Some(directory) = pid_file.parent() {
            ensure_private_directory(directory, euid)?;
        }
    }
    Ok(pid_file)
}

/// The account's runtime directory as its session gives it: Linux only,
/// where the login manager makes `$XDG_RUNTIME_DIR` (`/run/user/<uid>`) for
/// the account alone. macOS has none: its `$TMPDIR` is already the
/// account's own.
#[cfg(unix)]
fn user_runtime_dir() -> Option<std::ffi::OsString> {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("XDG_RUNTIME_DIR")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Root: `<ROOT_PID_DIRECTORY>/edamame_posture_supervisor.pid`, which only
/// root can create, or, where that directory does not exist (a container),
/// the same name in [`ROOT_FALLBACK_PID_DIRECTORY`] under `temp_dir`.
/// Another account: `edamame_posture_supervisor-<uid>.pid`
/// in its runtime directory when `runtime_dir` names one it alone can enter
/// ([`is_own_private_directory`]; Linux), else in `temp_dir` (macOS: the
/// account's own `$TMPDIR`; Linux without a runtime directory: usually
/// `/tmp`). A file there that is not the account's own is refused, and the
/// supervisor says so.
///
/// The runtime directory comes from the environment, so a start from a
/// shell without it (cron, `su` without a login session) looks in the
/// temporary directory and does not see a supervisor a login session
/// started: the pid file is the second guard, after the launcher's own
/// check that core services are not already running.
#[cfg(unix)]
fn daemon_pid_file_for(
    euid: libc::uid_t,
    runtime_dir: Option<&std::ffi::OsStr>,
    temp_dir: &std::path::Path,
    run_directory_exists: bool,
) -> std::path::PathBuf {
    if euid == 0 {
        let directory = if run_directory_exists {
            std::path::Path::new(ROOT_PID_DIRECTORY).to_path_buf()
        } else {
            temp_dir.join(ROOT_FALLBACK_PID_DIRECTORY)
        };
        return directory.join(format!("{DAEMON_PID_FILE_NAME}.pid"));
    }
    let directory = runtime_dir
        .map(std::path::Path::new)
        .filter(|dir| is_own_private_directory(dir, euid))
        .unwrap_or(temp_dir);
    directory.join(format!("{DAEMON_PID_FILE_NAME}-{euid}.pid"))
}

/// Make `directory` (0700) unless it exists, and accept it only when it is
/// [`is_own_private_directory`] for `euid`: a name another account took
/// first in a shared temporary directory is refused, never written in.
#[cfg(unix)]
fn ensure_private_directory(directory: &std::path::Path, euid: libc::uid_t) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "unable to create the pid directory {}: {}",
                directory.display(),
                e
            ))
        }
    }
    if is_own_private_directory(directory, euid) {
        Ok(())
    } else {
        Err(format!(
            "refusing the pid directory {}: not a directory of uid {} that only it can enter",
            directory.display(),
            euid
        ))
    }
}

/// An absolute path to a directory, not a link, that `euid` owns and no
/// other account can enter (no group or other bits: the runtime directory
/// is 0700 by its specification).
#[cfg(unix)]
fn is_own_private_directory(dir: &std::path::Path, euid: libc::uid_t) -> bool {
    use std::os::unix::fs::MetadataExt;
    dir.is_absolute()
        && std::fs::symlink_metadata(dir).is_ok_and(|metadata| {
            metadata.file_type().is_dir() && metadata.uid() == euid && metadata.mode() & 0o077 == 0
        })
}

/// Open the pid file for the supervisor, refusing anything but a regular
/// file of this account with one name: the open does not follow a link
/// (`O_NOFOLLOW`) or wait for a named pipe's reader (`O_NONBLOCK`), and the
/// checks are made on the opened descriptor ([`pid_file_refusal`]). An
/// existing file is made owner-only: read access is enough to `flock` it.
#[cfg(unix)]
fn open_pid_file(pid_file: &std::path::Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    // Close-on-exec (std's default): the daemon does not inherit the
    // descriptor, so the lock lives exactly as long as the supervisor.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(pid_file)
        .map_err(|e| format!("unable to open pid file {}: {}", pid_file.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("unable to read pid file {}: {}", pid_file.display(), e))?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if let Some(reason) = pid_file_refusal(
        meta.file_type().is_file(),
        meta.uid(),
        euid,
        meta.nlink(),
        meta.mode(),
    ) {
        return Err(format!(
            "refusing pid file {}: {}",
            pid_file.display(),
            reason
        ));
    }
    if meta.mode() & 0o7777 != 0o600 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("unable to restrict pid file {}: {}", pid_file.display(), e))?;
    }
    Ok(file)
}

/// Why an opened pid file is not the supervisor's to write, `None` when it
/// is: a regular file, owned by the supervisor's effective account, with one
/// link, and no permission beyond 0644.
#[cfg(unix)]
fn pid_file_refusal(
    is_regular_file: bool,
    owner: u32,
    euid: u32,
    links: u64,
    mode: u32,
) -> Option<String> {
    if !is_regular_file {
        return Some("not a regular file".to_string());
    }
    if owner != euid {
        return Some(format!("owned by uid {owner}, not by uid {euid}"));
    }
    if links != 1 {
        return Some(format!("{links} links to it, not one"));
    }
    let permissions = mode & 0o7777;
    if permissions & !0o644 != 0 {
        return Some(format!("mode {permissions:o} is wider than 644"));
    }
    None
}

/// Replace the pid file's content with this process's pid.
#[cfg(unix)]
fn record_pid(file: &mut std::fs::File) -> std::io::Result<()> {
    use std::io::Write;
    file.set_len(0)?;
    file.write_all(format!("{}\n", std::process::id()).as_bytes())
}

/// Take `pid_file`'s lock (a supervisor already holding it fails this one),
/// detach from the caller's standard streams, record this process's pid, then
/// run `daemon` and wait for it, so the daemon is reaped and the lock held
/// while it runs. Returns the supervisor's exit code: 0 once the daemon has
/// exited, whatever its status, 1 when it could not supervise.
#[cfg(unix)]
fn supervise(pid_file: &std::path::Path, daemon: &mut std::process::Command) -> i32 {
    use std::os::unix::io::AsRawFd;

    let mut file = match open_pid_file(pid_file) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("Error daemonizing: {}", e);
            return 1;
        }
    };
    // SAFETY: flock on a descriptor this process owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        eprintln!(
            "Error daemonizing: unable to lock pid file {}: {}",
            pid_file.display(),
            std::io::Error::last_os_error()
        );
        return 1;
    }
    if let Err(e) = redirect_standard_streams_to_dev_null() {
        eprintln!(
            "Error daemonizing: unable to redirect the standard streams: {}",
            e
        );
        return 1;
    }
    if record_pid(&mut file).is_err() {
        return 1;
    }

    // `output()`: wait for the daemon, whose stdout and stderr are pipes to
    // here and whose standard input is empty.
    match daemon.output() {
        Ok(output) => {
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                eprintln!("Background process exited with status: {}", output.status);
                if !stderr.is_empty() {
                    eprintln!("stderr: {}", stderr);
                }
                if !stdout.is_empty() {
                    eprintln!("stdout: {}", stdout);
                }
            }
            drop(file);
            0
        }
        Err(e) => {
            eprintln!("Failed to start background process: {}", e);
            1
        }
    }
}

/// Point stdin, stdout and stderr at /dev/null.
#[cfg(unix)]
fn redirect_standard_streams_to_dev_null() -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let dev_null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: dup2 onto the standard descriptors of this process.
        if unsafe { libc::dup2(dev_null.as_raw_fd(), fd) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "edamame_posture_detach_{}_{}",
            name,
            std::process::id()
        ))
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {}", what);
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn detached_child_leads_its_own_session_in_tmp_with_umask_027() {
        let out = scratch("props");
        let _ = std::fs::remove_file(&out);
        let mut child = std::process::Command::new("/bin/sh");
        child.arg("-c").arg(format!(
            "{{ umask; pwd -P; if read -r line; then echo stdin=data; else echo stdin=eof; fi; }} > '{}' 2>&1; sleep 2",
            out.display()
        ));
        detach(&mut child);
        let mut child = child.spawn().expect("spawn the detached child");
        let pid = child.id() as libc::pid_t;

        // A new session and process group led by the child; the test's own
        // session is left.
        let (sid, pgid, own_sid) =
            unsafe { (libc::getsid(pid), libc::getpgid(pid), libc::getsid(0)) };
        assert_eq!(sid, pid, "session leader");
        assert_eq!(pgid, pid, "process group leader");
        assert_ne!(sid, own_sid);

        wait_for("the child's report", || {
            std::fs::read_to_string(&out)
                .map(|t| t.lines().count() >= 3)
                .unwrap_or(false)
        });
        let report = std::fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = report.lines().collect();
        assert_eq!(lines[0].trim_start_matches('0'), "27", "umask: {}", report);
        let tmp = std::fs::canonicalize(DAEMON_WORKING_DIRECTORY).unwrap();
        assert_eq!(std::path::Path::new(lines[1]), tmp.as_path());
        assert_eq!(lines[2], "stdin=eof");
        assert!(child.wait().unwrap().success());
        let _ = std::fs::remove_file(&out);
    }

    /// Child half of the supervisor test: this test binary re-executed as a
    /// supervisor of `sleep`, the parent half watching it from outside.
    const SUPERVISE_PID_FILE_ENV: &str = "EDAMAME_POSTURE_TEST_SUPERVISE_PID_FILE";

    #[test]
    fn supervisor_holds_the_pid_file_lock_while_its_daemon_runs() {
        if let Ok(pid_file) = std::env::var(SUPERVISE_PID_FILE_ENV) {
            let mut daemon = std::process::Command::new("/bin/sh");
            daemon.arg("-c").arg("sleep 10");
            std::process::exit(supervise(std::path::Path::new(&pid_file), &mut daemon));
        }

        let pid_file = scratch("pid");
        let _ = std::fs::remove_file(&pid_file);
        let supervisor = |stderr: std::process::Stdio| {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "daemon::tests::supervisor_holds_the_pid_file_lock_while_its_daemon_runs",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SUPERVISE_PID_FILE_ENV, &pid_file)
                .stdout(std::process::Stdio::null())
                .stderr(stderr);
            detach(&mut command);
            command
        };
        let mut first = supervisor(std::process::Stdio::null())
            .spawn()
            .expect("spawn the supervisor");
        let first_pid = first.id();
        wait_for("the pid file", || {
            std::fs::read_to_string(&pid_file)
                .map(|t| t == format!("{}\n", first_pid))
                .unwrap_or(false)
        });

        // Locked while the daemon runs: a second supervisor fails at once,
        // and says why on the stderr it was given.
        let file = std::fs::File::open(&pid_file).unwrap();
        assert_ne!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let second = supervisor(std::process::Stdio::piped()).output().unwrap();
        assert_eq!(second.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&second.stderr).contains("unable to lock pid file"),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        // Owner-only: read access is enough to lock it.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pid_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "pid file mode {:o}", mode);

        // The supervisor exits 0 once its daemon has, releasing the lock.
        assert_eq!(first.wait().unwrap().code(), Some(0));
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let _ = std::fs::remove_file(&pid_file);
    }

    /// A link at the pid file's name is refused, whatever it points at, and
    /// the file it points at is left as it was.
    #[test]
    fn a_planted_link_is_refused_and_its_target_left_alone() {
        let target = scratch("link_target");
        std::fs::write(&target, "precious\n").unwrap();
        let pid_file = scratch("link_pid");
        let _ = std::fs::remove_file(&pid_file);
        std::os::unix::fs::symlink(&target, &pid_file).unwrap();
        let error = open_pid_file(&pid_file).expect_err("a link is refused");
        assert!(error.contains("unable to open pid file"), "{error}");

        // The supervisor fails before it starts the daemon.
        let ran = scratch("link_daemon_ran");
        let _ = std::fs::remove_file(&ran);
        let mut daemon = std::process::Command::new("/bin/sh");
        daemon.arg("-c").arg(format!("touch '{}'", ran.display()));
        assert_eq!(supervise(&pid_file, &mut daemon), 1);
        assert!(!ran.exists(), "the daemon must not start");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious\n");

        // A dangling link creates nothing where it points.
        let missing = scratch("link_missing_target");
        let _ = std::fs::remove_file(&missing);
        std::fs::remove_file(&pid_file).unwrap();
        std::os::unix::fs::symlink(&missing, &pid_file).unwrap();
        assert!(open_pid_file(&pid_file).is_err());
        assert!(!missing.exists());

        for path in [&pid_file, &target] {
            let _ = std::fs::remove_file(path);
        }
    }

    /// A named pipe at the name is refused at once: the open does not wait
    /// for a reader.
    #[test]
    fn a_named_pipe_is_refused_without_waiting() {
        let pid_file = scratch("fifo_pid");
        let _ = std::fs::remove_file(&pid_file);
        let c_path = std::ffi::CString::new(pid_file.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: mkfifo on a NUL-terminated path this test owns.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let path = pid_file.clone();
        std::thread::spawn(move || {
            let _ = tx.send(open_pid_file(&path).map(|_| ()));
        });
        let outcome = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the open of a named pipe must not wait");
        assert!(outcome.is_err(), "a named pipe is refused");

        // Also while something holds its read end: then the open succeeds
        // and the descriptor's type refuses it.
        use std::os::unix::fs::OpenOptionsExt;
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pid_file)
            .unwrap();
        let error = open_pid_file(&pid_file).expect_err("a named pipe is refused");
        assert!(error.contains("not a regular file"), "{error}");
        drop(reader);
        let _ = std::fs::remove_file(&pid_file);
    }

    /// A second name for the file, or a file others may write, is not the
    /// supervisor's; an existing owner-only or 0644 file of this account is
    /// (a stale file a crashed supervisor left), and it is made owner-only.
    #[test]
    fn links_and_wide_modes_are_refused_and_a_stale_file_is_reused() {
        use std::os::unix::fs::PermissionsExt;

        let pid_file = scratch("stale_pid");
        let second_name = scratch("stale_pid_second_name");
        let _ = std::fs::remove_file(&pid_file);
        let _ = std::fs::remove_file(&second_name);
        std::fs::write(&pid_file, "4242\nleft by a supervisor that died\n").unwrap();
        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        std::fs::hard_link(&pid_file, &second_name).unwrap();
        let error = open_pid_file(&pid_file).expect_err("two names");
        assert!(error.contains("2 links"), "{error}");
        std::fs::remove_file(&second_name).unwrap();

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = open_pid_file(&pid_file).expect_err("writable by others");
        assert!(error.contains("wider than 644"), "{error}");

        // The stale file: reused, made owner-only, its content replaced.
        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut file = open_pid_file(&pid_file).expect("a stale file of this account");
        assert_eq!(
            std::fs::metadata(&pid_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        record_pid(&mut file).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pid_file).unwrap(),
            format!("{}\n", std::process::id())
        );
        drop(file);
        let _ = std::fs::remove_file(&pid_file);
    }

    /// A file another account owns is refused. Changing a file's owner takes
    /// root, so the end-to-end half runs only as root (the CI's sudo legs);
    /// the rule itself is checked for any account.
    #[test]
    fn a_file_of_another_account_is_refused() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let other = if euid == 0 { 1 } else { 0 };
        assert!(pid_file_refusal(true, other, euid, 1, 0o100600)
            .is_some_and(|reason| reason.contains("owned by uid")));
        assert_eq!(pid_file_refusal(true, euid, euid, 1, 0o100600), None);
        assert_eq!(pid_file_refusal(true, euid, euid, 1, 0o100644), None);
        assert!(pid_file_refusal(true, euid, euid, 1, 0o100664).is_some());
        assert!(
            pid_file_refusal(true, euid, euid, 1, 0o104600).is_some(),
            "setuid"
        );
        assert!(pid_file_refusal(false, euid, euid, 1, 0o010600).is_some());
        assert!(pid_file_refusal(true, euid, euid, 2, 0o100600).is_some());

        if euid == 0 {
            // In a directory of root's alone, not in the shared temporary
            // directory: there Linux's `fs.protected_regular` refuses root's
            // open of another account's file (EACCES) before the descriptor
            // check this test is about.
            let guard = RemoveOnDrop(scratch("foreign_pid_dir"));
            let _ = std::fs::remove_dir_all(&guard.0);
            ensure_private_directory(&guard.0, 0).unwrap();
            let pid_file = guard.0.join("foreign.pid");
            std::fs::write(&pid_file, "").unwrap();
            let c_path = std::ffi::CString::new(pid_file.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: chown on a NUL-terminated path this test owns.
            assert_eq!(unsafe { libc::chown(c_path.as_ptr(), 65534, 65534) }, 0);
            let error = open_pid_file(&pid_file).expect_err("another account's file");
            assert!(error.contains("owned by uid 65534"), "{error}");
        }
    }

    /// A directory a test made, removed with what it holds when the test
    /// ends, failed or not.
    struct RemoveOnDrop(std::path::PathBuf);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn root_keeps_the_pid_file_in_the_run_directory_and_others_in_their_temp() {
        let root = daemon_pid_file_for(0, None, std::path::Path::new("/caller/tmp"), true);
        assert_eq!(
            root,
            std::path::Path::new(ROOT_PID_DIRECTORY).join("edamame_posture_supervisor.pid")
        );
        assert!(!root.starts_with("/tmp") && !root.starts_with("/caller"));
        // Not the OpenRC script's own pid file.
        assert_ne!(root, std::path::Path::new("/run/edamame_posture.pid"));
        // Without a run directory (a container): root's own directory in
        // the temporary directory.
        assert_eq!(
            daemon_pid_file_for(0, None, std::path::Path::new("/caller/tmp"), false),
            std::path::Path::new("/caller/tmp/edamame_posture-root/edamame_posture_supervisor.pid")
        );
        for run_directory_exists in [true, false] {
            assert_eq!(
                daemon_pid_file_for(
                    501,
                    None,
                    std::path::Path::new("/Users/a/T"),
                    run_directory_exists
                ),
                std::path::Path::new("/Users/a/T/edamame_posture_supervisor-501.pid")
            );
        }
    }

    /// The fallback directory is made owner-only, and a name another
    /// account took first, a link or a directory others can enter is
    /// refused.
    #[test]
    fn a_pid_directory_is_made_private_or_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let base = scratch("pid_directory");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let directory = base.join("edamame_posture-root");
        ensure_private_directory(&directory, euid).unwrap();
        let metadata = std::fs::symlink_metadata(&directory).unwrap();
        assert!(metadata.is_dir());
        assert_eq!((metadata.uid(), metadata.mode() & 0o777), (euid, 0o700));
        // Made already: taken again.
        ensure_private_directory(&directory, euid).unwrap();
        // Another account's: the directory is this account's, the check is
        // for another uid.
        assert!(ensure_private_directory(&directory, euid.wrapping_add(1)).is_err());
        // Open to others.
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_private_directory(&directory, euid).is_err());
        // A link to a private directory, and a file.
        let private = base.join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&private, &link).unwrap();
        assert!(ensure_private_directory(&link, euid).is_err());
        let file = base.join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(ensure_private_directory(&file, euid).is_err());
        // A parent that does not exist.
        assert!(
            ensure_private_directory(&base.join("missing/edamame_posture-root"), euid).is_err()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A runtime directory is taken only when this account alone can enter
    /// it; anything else leaves the pid file in the temporary directory, and
    /// root never leaves its run directory.
    #[test]
    fn a_user_keeps_the_pid_file_in_its_own_runtime_directory_only() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let temp = std::path::Path::new("/caller/tmp");
        let base = scratch("runtime_dir");
        let _ = std::fs::remove_dir_all(&base);
        let runtime = base.join("run");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The account the directory belongs to: this one, or under root
        // (which never uses a runtime directory) an unprivileged one.
        let user = if euid == 0 {
            let c_path = std::ffi::CString::new(runtime.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::chown(c_path.as_ptr(), 65534, 65534) }, 0);
            65534
        } else {
            euid
        };
        let in_temp = temp.join(format!("edamame_posture_supervisor-{user}.pid"));
        let pick = |dir: &std::path::Path, uid| {
            daemon_pid_file_for(uid, Some(dir.as_os_str()), temp, true)
        };

        assert_eq!(
            pick(&runtime, user),
            runtime.join(format!("edamame_posture_supervisor-{user}.pid"))
        );
        assert_eq!(
            pick(&runtime, 0),
            std::path::Path::new(ROOT_PID_DIRECTORY).join("edamame_posture_supervisor.pid"),
            "root keeps its run directory whatever its environment says"
        );
        // Another account's directory, as seen by an account it is not.
        assert_eq!(
            pick(&runtime, user + 1),
            temp.join(format!("edamame_posture_supervisor-{}.pid", user + 1))
        );
        // Not set, relative, missing.
        assert_eq!(daemon_pid_file_for(user, None, temp, true), in_temp);
        assert_eq!(pick(std::path::Path::new("run/user/1000"), user), in_temp);
        assert_eq!(pick(&base.join("missing"), user), in_temp);
        // A link to the account's own directory.
        let link = base.join("link");
        std::os::unix::fs::symlink(&runtime, &link).unwrap();
        assert_eq!(pick(&link, user), in_temp);
        // A file, not a directory.
        let file = base.join("file");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        if euid == 0 {
            let c_path = std::ffi::CString::new(file.to_string_lossy().as_bytes()).unwrap();
            // SAFETY: a valid NUL-terminated path.
            assert_eq!(unsafe { libc::chown(c_path.as_ptr(), 65534, 65534) }, 0);
        }
        assert_eq!(pick(&file, user), in_temp);
        // Open to the group or to others.
        for mode in [0o750, 0o705, 0o1777] {
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(pick(&runtime, user), in_temp, "mode {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The GitLab token reaches curl on its standard input. A stand-in for
    /// curl records its arguments and its input.
    #[test]
    fn the_gitlab_token_goes_to_curl_on_stdin() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("gitlab_curl");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (args_file, stdin_file) = (dir.join("args"), dir.join("stdin"));
        let program = dir.join("curl");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\n",
                args_file.display(),
                stdin_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();

        const TOKEN: &str = "glpat-not-a-real-token";
        let url = "https://gitlab.com/api/v4/projects/1/pipelines/2/cancel";
        let header = gitlab_token_header(&format!("  {TOKEN}\n")).unwrap();
        // A script just written can be busy for a moment while another
        // test's child still holds its descriptor between fork and exec.
        let run = |program: &std::path::Path| loop {
            match run_with_header_on_stdin(gitlab_cancel_curl(program.as_os_str(), url), &header) {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                other => break other.unwrap(),
            }
        };
        assert!(run(&program).success());

        let args = std::fs::read_to_string(&args_file).unwrap();
        assert!(!args.contains(TOKEN), "{args}");
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            ["-s", "-S", "-f", "-X", "POST", "-H", "@-", url]
        );
        // curl does not inherit the token's variable.
        let curl = gitlab_cancel_curl(program.as_os_str(), url);
        assert!(curl
            .get_envs()
            .any(|(key, value)| key == "GITLAB_TOKEN" && value.is_none()));
        assert_eq!(
            std::fs::read_to_string(&stdin_file).unwrap(),
            format!("PRIVATE-TOKEN: {TOKEN}\n")
        );

        // A program that exits without reading still reports its status.
        let quit = dir.join("quit");
        std::fs::write(&quit, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&quit, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(run(&quit).code(), Some(3));

        // The whole cancel: curl's version first, then the request; an
        // HTTP error (curl's exit 22 under `-f`) is a failure, and a curl
        // too old to read the header from its standard input is refused
        // before anything is sent.
        let fake = |name: &str, version: &str, exit: i32| {
            let path = dir.join(name);
            let sent = dir.join(format!("{name}.sent"));
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; exit 0; fi\n\
                     cat > '{}'\nexit {exit}\n",
                    sent.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            (path, sent)
        };
        let busy = format!("os error {}", libc::ETXTBSY);
        let cancel = |program: &std::path::Path| loop {
            match cancel_gitlab_pipeline(program.as_os_str(), url, &header) {
                Err(e) if e.contains(&busy) => std::thread::sleep(Duration::from_millis(20)),
                other => break other,
            }
        };
        let (accepted, accepted_sent) = fake("accepted", "curl 8.5.0 (x86_64-pc-linux-gnu)", 0);
        assert_eq!(cancel(&accepted), Ok(()));
        assert_eq!(
            std::fs::read_to_string(&accepted_sent).unwrap(),
            format!("PRIVATE-TOKEN: {TOKEN}\n")
        );
        let (refused, refused_sent) = fake("refused", "curl 8.5.0 (x86_64-pc-linux-gnu)", 22);
        let error = cancel(&refused).expect_err("an HTTP error is no cancellation");
        assert!(error.contains("HTTP error"), "{error}");
        assert!(refused_sent.exists());
        let (old, old_sent) = fake("old", "curl 7.54.1 (x86_64-apple-darwin17.0)", 0);
        let error = cancel(&old).expect_err("a curl that cannot read the header");
        assert!(error.contains("7.55"), "{error}");
        assert!(!old_sent.exists(), "nothing is sent without the token");
        for (output, readable) in [
            ("curl 7.55.0 (x86_64-pc-linux-gnu) libcurl/7.55.0", true),
            ("curl 7.88.1 (aarch64-unknown-linux-gnu)", true),
            ("curl 8.7.1 (x86_64-apple-darwin25.0)", true),
            ("curl 10.0.0-DEV", true),
            ("curl 7.54.0 (x86_64-apple-darwin17.0)", false),
            ("curl 6.99.9", false),
            ("curl x.y", false),
            ("not curl 8.5.0", false),
            ("", false),
        ] {
            assert_eq!(
                curl_reads_headers_from_stdin(output).is_ok(),
                readable,
                "{output:?}"
            );
        }

        // A token that would add a header of its own, or none at all.
        assert!(gitlab_token_header("glpat-a\nX-Other: b").is_err());
        assert!(gitlab_token_header("glpat-a\rb").is_err());
        assert!(gitlab_token_header("  ").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod live_gate_tests {
    use super::*;
    use flodbadd::sessions::{SessionInfo, WhitelistState};

    /// What the daemon answers, per read. A read the check must not make
    /// answers an error, so making it shows as a refusal or a failed test.
    struct FakeReads {
        capturing: Result<bool, String>,
        wanted: Result<bool, String>,
        run: Result<CaptureRunAPI, String>,
        whitelist: Result<String, String>,
        conformance: Result<bool, String>,
        lan: Result<Vec<SessionInfoAPI>, String>,
        blacklisted: Result<Vec<SessionInfoAPI>, String>,
        /// How many times each read was made.
        reads: std::cell::RefCell<std::collections::BTreeMap<&'static str, u32>>,
    }

    impl FakeReads {
        fn count(&self, read: &'static str) {
            *self.reads.borrow_mut().entry(read).or_default() += 1;
        }
        fn made(&self, read: &'static str) -> u32 {
            self.reads.borrow().get(read).copied().unwrap_or(0)
        }
    }

    impl LiveSessionReads for FakeReads {
        fn is_capturing(&self) -> Result<bool, String> {
            self.count("is_capturing");
            self.capturing.clone()
        }
        fn capture_wanted(&self) -> Result<bool, String> {
            self.count("capture_wanted");
            self.wanted.clone()
        }
        fn capture_run(&self) -> Result<CaptureRunAPI, String> {
            self.count("capture_run");
            self.run.clone()
        }
        fn whitelist_name(&self) -> Result<String, String> {
            self.count("whitelist_name");
            self.whitelist.clone()
        }
        fn whitelist_conformance(&self) -> Result<bool, String> {
            self.conformance.clone()
        }
        fn lan_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
            self.lan.clone()
        }
        fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
            self.blacklisted.clone()
        }
    }

    fn not_read<T>() -> Result<T, String> {
        Err("read that the check must not make".to_string())
    }

    fn failed<T>() -> Result<T, String> {
        Err("connection refused".to_string())
    }

    fn session(uid: &str, state: WhitelistState) -> SessionInfoAPI {
        let mut session = SessionInfo::default();
        session.uid = uid.to_string();
        session.is_whitelisted = state;
        SessionInfoAPI::from(session)
    }

    /// A session between two LAN addresses (local traffic), or to a public
    /// address.
    fn session_between(uid: &str, src: &str, dst: &str) -> SessionInfoAPI {
        let mut session = SessionInfo::default();
        session.uid = uid.to_string();
        session.session.src_ip = src.parse().unwrap();
        session.session.dst_ip = dst.parse().unwrap();
        SessionInfoAPI::from(session)
    }

    /// What the core says of a capture whose ends nobody asked for were
    /// `ends`, oldest first.
    fn run_with(ends: &[CaptureEndAPI]) -> CaptureRunAPI {
        CaptureRunAPI {
            known: true,
            unknown_reason: String::new(),
            running: vec!["eth0".to_string()],
            ended: Vec::new(),
            unasked_ends: ends.len() as u64,
            recent_unasked_ends: ends.to_vec(),
        }
    }

    /// The capture is off; the daemon holds no blacklisted session.
    fn capture_off() -> FakeReads {
        FakeReads {
            capturing: Ok(false),
            wanted: not_read(),
            run: Ok(run_with(&[])),
            whitelist: Ok("custom_whitelist".to_string()),
            conformance: not_read(),
            lan: not_read(),
            blacklisted: Ok(Vec::new()),
            reads: Default::default(),
        }
    }

    fn capturing_clean() -> FakeReads {
        FakeReads {
            capturing: Ok(true),
            wanted: not_read(),
            run: Ok(run_with(&[])),
            whitelist: Ok("custom_whitelist".to_string()),
            conformance: Ok(true),
            lan: not_read(),
            blacklisted: Ok(Vec::new()),
            reads: Default::default(),
        }
    }

    fn refusal_says(refusal: &Option<String>, words: &[&str]) {
        let refusal = refusal.as_deref().expect("a refusal");
        for word in words {
            assert!(refusal.contains(word), "{word}: {refusal}");
        }
    }

    /// With the capture off the whitelist check refuses without reading:
    /// the daemon serves no whitelist state then. Each read that fails is a
    /// refusal of this check, never "nothing to check" or "no violation";
    /// a clean answer passes, a non-conforming session is a violation.
    #[test]
    fn live_whitelist_check_fails_closed() {
        let checks = collect_session_violations(&capture_off(), true, false, true);
        assert!(checks.sessions.is_empty());
        refusal_says(
            &checks.whitelist_refusal,
            &["capture is not running", "custom_whitelist"],
        );
        assert_eq!(checks.blacklist_refusal, None);

        // No whitelist active: nothing to check, whatever the capture.
        for capturing in [Ok(false), failed()] {
            let mut none_active = capture_off();
            none_active.capturing = capturing;
            none_active.whitelist = Ok(String::new());
            let checks = collect_session_violations(&none_active, true, false, true);
            assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());
        }

        let mut no_state = capturing_clean();
        no_state.capturing = failed();
        let checks = collect_session_violations(&no_state, true, false, true);
        refusal_says(
            &checks.whitelist_refusal,
            &["capture state could not be read", "connection refused"],
        );

        let mut no_name = capturing_clean();
        no_name.whitelist = failed();
        let checks = collect_session_violations(&no_name, true, false, true);
        refusal_says(
            &checks.whitelist_refusal,
            &["active whitelist could not be read"],
        );

        let mut no_conformance = capturing_clean();
        no_conformance.conformance = failed();
        let checks = collect_session_violations(&no_conformance, true, false, true);
        refusal_says(
            &checks.whitelist_refusal,
            &["did not answer the whitelist check"],
        );

        let mut no_list = capturing_clean();
        no_list.conformance = Ok(false);
        no_list.lan = failed();
        let checks = collect_session_violations(&no_list, true, false, true);
        assert!(checks.sessions.is_empty());
        refusal_says(&checks.whitelist_refusal, &["could not be read"]);

        // Clean.
        let checks = collect_session_violations(&capturing_clean(), true, false, true);
        assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());

        // Violation: the non-conforming session is listed and counted.
        let mut violation = capturing_clean();
        violation.conformance = Ok(false);
        violation.lan = Ok(vec![
            session("conforming", WhitelistState::Conforming),
            session("outside", WhitelistState::NonConforming),
        ]);
        let checks = collect_session_violations(&violation, true, false, true);
        assert!(checks.whitelist_refusal.is_none());
        assert_eq!(checks.sessions.len(), 1);
        assert_eq!(checks.sessions[0].uid, "outside");
        assert_eq!((checks.non_conforming, checks.blacklisted), (1, 0));
    }

    /// The blacklist check reads the daemon's list whatever the capture: on,
    /// off, or its state unanswered. A blacklisted session the daemon holds
    /// is a violation; "none" is a refusal unless the capture runs; a list
    /// the daemon did not answer is a refusal of this check.
    #[test]
    fn live_blacklist_check_reads_what_the_daemon_holds() {
        let checks = collect_session_violations(&capture_off(), false, true, true);
        assert!(checks.sessions.is_empty());
        refusal_says(
            &checks.blacklist_refusal,
            &["capture is not running", "blacklisted"],
        );

        for capturing in [Ok(true), Ok(false), failed()] {
            let mut held = capture_off();
            held.capturing = capturing.clone();
            held.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
            let checks = collect_session_violations(&held, false, true, true);
            assert_eq!(checks.blacklist_refusal, None, "{capturing:?}");
            assert_eq!(checks.sessions.len(), 1, "{capturing:?}");
            assert_eq!(checks.sessions[0].uid, "held");
            assert_eq!((checks.non_conforming, checks.blacklisted), (0, 1));
        }

        // The capture state unanswered and none held: a refusal.
        let mut unknown = capture_off();
        unknown.capturing = failed();
        let checks = collect_session_violations(&unknown, false, true, true);
        assert!(checks.sessions.is_empty());
        refusal_says(
            &checks.blacklist_refusal,
            &["capture state could not be read", "none can be ruled out"],
        );

        // The list unanswered: a refusal, with the capture on or off.
        for capturing in [Ok(true), Ok(false)] {
            let mut no_list = capturing_clean();
            no_list.capturing = capturing;
            no_list.blacklisted = failed();
            let checks = collect_session_violations(&no_list, false, true, true);
            assert!(checks.sessions.is_empty());
            refusal_says(
                &checks.blacklist_refusal,
                &[
                    "blacklisted sessions could not be read",
                    "connection refused",
                ],
            );
        }

        let checks = collect_session_violations(&capturing_clean(), false, true, true);
        assert!(checks.sessions.is_empty() && checks.blacklist_refusal.is_none());
    }

    /// Without `--include-local-traffic` the held list is filtered first:
    /// only local blacklisted sessions held with the capture off rule out no
    /// global one, so the check refuses; a global one held is a violation.
    #[test]
    fn live_blacklist_check_decides_after_the_local_traffic_filter() {
        // The filter is the core's (`filter_global_sessions`).
        edamame_foundation::runtime::init();
        let local = session_between("local", "192.168.1.10", "192.168.1.20");
        let global = session_between("global", "192.168.1.10", "8.8.8.8");

        let mut local_only = capture_off();
        local_only.blacklisted = Ok(vec![local.clone()]);
        let checks = collect_session_violations(&local_only, false, true, false);
        assert!(checks.sessions.is_empty());
        refusal_says(&checks.blacklist_refusal, &["capture is not running"]);

        // The same list with local traffic included: a violation.
        let checks = collect_session_violations(&local_only, false, true, true);
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.sessions.len(), 1);

        // Capture on, only local sessions held: clean.
        let mut capturing_local = capturing_clean();
        capturing_local.blacklisted = Ok(vec![local.clone()]);
        let checks = collect_session_violations(&capturing_local, false, true, false);
        assert!(checks.sessions.is_empty() && checks.blacklist_refusal.is_none());

        // A global session held beside it: a violation, the local one left out.
        let mut both = capture_off();
        both.blacklisted = Ok(vec![local, global]);
        let checks = collect_session_violations(&both, false, true, false);
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.sessions.len(), 1);
        assert_eq!(checks.sessions[0].uid, "global");
    }

    /// No check asked for reads nothing.
    #[test]
    fn live_session_checks_read_nothing_unasked() {
        let unread = FakeReads {
            capturing: not_read(),
            wanted: not_read(),
            run: not_read(),
            whitelist: not_read(),
            conformance: not_read(),
            lan: not_read(),
            blacklisted: not_read(),
            reads: Default::default(),
        };
        let checks = collect_session_violations(&unread, false, false, true);
        assert!(checks.sessions.is_empty());
        assert!(checks.whitelist_refusal.is_none() && checks.blacklist_refusal.is_none());
    }

    /// Every check but the capture check, which has its own tests.
    const EVERY_CHECK: LiveGateChecks = LiveGateChecks {
        whitelist: true,
        blacklist: true,
        findings: true,
        capture: false,
        include_local_traffic: true,
    };

    fn detector_off() -> Result<(u64, String), String> {
        Err("Attack pattern detector is not running".to_string())
    }

    fn two_findings() -> Result<(u64, String), String> {
        Ok((2, "HIGH/CRITICAL severity".to_string()))
    }

    /// A read the daemon did not answer is a refusal of its own check only:
    /// the other session check and the findings, read in process, still
    /// decide, and a violation they find cancels.
    #[test]
    fn a_failed_read_refuses_its_own_check_only() {
        // The capture state unanswered: the whitelist check refuses; a held
        // blacklisted session and new findings still count.
        let mut no_state = capture_off();
        no_state.capturing = failed();
        no_state.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
        let cycle = live_gate_cycle(
            &no_state,
            two_findings,
            &EVERY_CHECK,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        let violations = &cycle.violations;
        assert!(!violations.is_empty(), "the cycle cancels");
        assert_eq!(violations.blacklisted, 1);
        assert_eq!(violations.vulnerability_findings, 2);
        assert!(violations.whitelist_refusal.is_some());
        assert!(violations.blacklist_refusal.is_none());
        assert!(violations.detector_refusal.is_none());

        // Every session read unanswered: the findings still run and cancel.
        let down = FakeReads {
            capturing: failed(),
            wanted: failed(),
            run: failed(),
            whitelist: failed(),
            conformance: failed(),
            lan: failed(),
            blacklisted: failed(),
            reads: Default::default(),
        };
        let cycle = live_gate_cycle(
            &down,
            two_findings,
            &EVERY_CHECK,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert_eq!(cycle.violations.vulnerability_findings, 2);
        assert!(!cycle.violations.is_empty(), "the findings cancel");
        assert!(cycle.violations.whitelist_refusal.is_some());
        assert!(cycle.violations.blacklist_refusal.is_some());
        assert_eq!(cycle.log.len(), 2, "{:?}", cycle.log);

        // The blacklist unanswered: a whitelist violation still cancels.
        let mut no_blacklist = capturing_clean();
        no_blacklist.conformance = Ok(false);
        no_blacklist.lan = Ok(vec![session("outside", WhitelistState::NonConforming)]);
        no_blacklist.blacklisted = failed();
        let cycle = live_gate_cycle(
            &no_blacklist,
            || Ok((0, "HIGH/CRITICAL severity".to_string())),
            &EVERY_CHECK,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert_eq!(cycle.violations.non_conforming, 1);
        assert!(cycle.violations.blacklist_refusal.is_some());
        assert!(!cycle.violations.is_empty());

        // The whitelist name unanswered: the blacklist check still decides.
        let mut no_name = capture_off();
        no_name.whitelist = failed();
        no_name.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
        let cycle = live_gate_cycle(
            &no_name,
            detector_off,
            &EVERY_CHECK,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert_eq!(cycle.violations.blacklisted, 1);
        assert!(cycle.violations.whitelist_refusal.is_some());
        assert!(cycle.violations.detector_refusal.is_some());
    }

    /// Cycles of the live gate with the daemon's reads faked: a held
    /// blacklisted session cancels with the capture off; each check that
    /// cannot certify is logged when it starts, when its reason changes and
    /// once when it ends, and never makes the cycle cancel by itself.
    #[test]
    fn live_gate_cycles_log_refusals_as_news_and_cancel_on_held_sessions() {
        let mut log = RefusalLog::default();
        let mut watch = LiveGateWatch::default();

        // Capture off, nothing held, detector off: three refusals, no cancel.
        let cycle = live_gate_cycle(
            &capture_off(),
            detector_off,
            &EVERY_CHECK,
            &mut log,
            &mut watch,
        );
        assert!(cycle.violations.is_empty(), "a refusal cancels nothing");
        assert_eq!(cycle.log.len(), 3, "{:?}", cycle.log);
        assert!(
            cycle.log[0].contains("whitelist check certifies nothing"),
            "{:?}",
            cycle.log
        );
        assert!(
            cycle.log[1].contains("blacklist check certifies nothing"),
            "{:?}",
            cycle.log
        );
        assert!(
            cycle.log[2].contains("attack pattern check certifies nothing"),
            "{:?}",
            cycle.log
        );

        // The same state again: nothing is news.
        let cycle = live_gate_cycle(
            &capture_off(),
            detector_off,
            &EVERY_CHECK,
            &mut log,
            &mut watch,
        );
        assert!(cycle.log.is_empty(), "{:?}", cycle.log);

        // The capture state unanswered: both session checks still refuse,
        // for another reason; the detector's refusal is unchanged.
        let mut no_state = capture_off();
        no_state.capturing = failed();
        let cycle = live_gate_cycle(&no_state, detector_off, &EVERY_CHECK, &mut log, &mut watch);
        assert!(cycle.violations.is_empty());
        assert_eq!(cycle.log.len(), 2, "{:?}", cycle.log);
        assert!(cycle
            .log
            .iter()
            .all(|line| line.contains("still certifies nothing, now")));
        assert!(cycle
            .log
            .iter()
            .all(|line| line.contains("connection refused")));

        // A blacklisted session held with the capture off: the cycle
        // cancels; the blacklist check certifies again.
        let mut held = capture_off();
        held.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
        let cycle = live_gate_cycle(&held, detector_off, &EVERY_CHECK, &mut log, &mut watch);
        assert!(
            !cycle.violations.is_empty(),
            "a held blacklisted session cancels"
        );
        assert_eq!(cycle.violations.sessions[0].uid, "held");
        assert_eq!(cycle.log.len(), 2, "{:?}", cycle.log);
        assert!(cycle
            .log
            .iter()
            .any(|line| line.contains("whitelist check still certifies nothing, now")));
        assert!(cycle
            .log
            .iter()
            .any(|line| line.contains("blacklist check certifies again")));

        // The capture runs and the detector answers: everything certifies.
        let cycle = live_gate_cycle(
            &capturing_clean(),
            || Ok((0, "HIGH/CRITICAL severity".to_string())),
            &EVERY_CHECK,
            &mut log,
            &mut watch,
        );
        assert!(cycle.violations.is_empty());
        assert_eq!(cycle.log.len(), 2, "{:?}", cycle.log);
        assert!(cycle
            .log
            .iter()
            .any(|line| line.contains("whitelist check certifies again")));
        assert!(cycle
            .log
            .iter()
            .any(|line| line.contains("attack pattern check certifies again")));

        // A check not asked for is not run.
        let only_blacklist = LiveGateChecks {
            whitelist: false,
            blacklist: true,
            findings: false,
            capture: false,
            include_local_traffic: true,
        };
        let cycle = live_gate_cycle(
            &capturing_clean(),
            || -> Result<(u64, String), String> { panic!("findings not asked for") },
            &only_blacklist,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert!(cycle.violations.is_empty() && cycle.log.is_empty());
    }

    /// What the loop writes to the daemon's log: every line of the cycle,
    /// then, when it cancels, the reason as counts per check and nothing of
    /// the sessions themselves.
    #[test]
    fn a_cycle_reaches_the_log_with_the_reason_of_its_cancel() {
        let mut written = Vec::new();
        let mut log = RefusalLog::default();
        let mut watch = LiveGateWatch::default();
        let cycle = live_gate_cycle(
            &capture_off(),
            detector_off,
            &EVERY_CHECK,
            &mut log,
            &mut watch,
        );
        assert_eq!(cycle.log.len(), 3);
        assert_eq!(
            cycle.news,
            vec![
                "Live gate: the whitelist check reads the custom whitelist ('custom_whitelist', set with set-custom-whitelists)"
                    .to_string()
            ]
        );
        let expected: Vec<String> = cycle.news.iter().chain(&cycle.log).cloned().collect();
        let cancel = report_live_gate_cycle(cycle, |line| written.push(line.to_string()));
        assert!(cancel.is_none(), "refusals cancel nothing");
        assert_eq!(written, expected, "every line of the cycle is logged");

        let mut held = capturing_clean();
        held.conformance = Ok(false);
        held.lan = Ok(vec![
            session("outside-1", WhitelistState::NonConforming),
            session("outside-2", WhitelistState::NonConforming),
        ]);
        held.blacklisted = Ok(vec![session("held-secret-argv", WhitelistState::Unknown)]);
        let mut written = Vec::new();
        let cycle = live_gate_cycle(&held, two_findings, &EVERY_CHECK, &mut log, &mut watch);
        let lines = cycle.log.clone();
        let cancel = report_live_gate_cycle(cycle, |line| written.push(line.to_string()))
            .expect("violations cancel");
        assert_eq!(cancel.sessions.len(), 3);
        assert_eq!(written.len(), lines.len() + 1, "{written:?}");
        assert_eq!(written[..lines.len()], lines[..]);
        let reason = written.last().unwrap();
        assert!(reason.contains("cancelling the pipeline"), "{reason}");
        assert!(
            reason.contains("2 session(s) outside the whitelist (the whitelist check)"),
            "{reason}"
        );
        assert!(
            reason.contains("1 blacklisted session(s) (the blacklist check)"),
            "{reason}"
        );
        assert!(
            reason.contains(
                "2 attack pattern finding(s), HIGH/CRITICAL severity (the attack pattern check)"
            ),
            "{reason}"
        );
        assert!(
            !reason.contains("held-secret-argv") && !reason.contains("outside-1"),
            "{reason}"
        );

        // Findings alone: the reason names only the attack pattern check
        // (the whitelist read is the same: no news).
        let cycle = live_gate_cycle(
            &capturing_clean(),
            two_findings,
            &EVERY_CHECK,
            &mut RefusalLog::default(),
            &mut watch,
        );
        let mut written = Vec::new();
        assert!(report_live_gate_cycle(cycle, |line| written.push(line.to_string())).is_some());
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(
            !written[0].contains("whitelist") && !written[0].contains("blacklist"),
            "{written:?}"
        );
    }

    /// The capture check alone, as a daemon started with `--packet-capture`
    /// and `--cancel-on-violation` runs it.
    const CAPTURE_ONLY: LiveGateChecks = LiveGateChecks {
        whitelist: false,
        blacklist: false,
        findings: false,
        capture: true,
        include_local_traffic: true,
    };

    /// The daemon's capture state: running, or not, wanted or not.
    fn capture(capturing: Result<bool, String>, wanted: Result<bool, String>) -> FakeReads {
        FakeReads {
            capturing,
            wanted,
            run: Ok(run_with(&[])),
            whitelist: not_read(),
            conformance: not_read(),
            lan: not_read(),
            blacklisted: not_read(),
            reads: Default::default(),
        }
    }

    fn no_findings() -> Result<(u64, String), String> {
        panic!("findings not asked for")
    }

    /// The cycles of one daemon's gate, from its first.
    struct Gate {
        log: RefusalLog,
        watch: LiveGateWatch,
    }

    impl Gate {
        fn new() -> Self {
            Gate {
                log: RefusalLog::default(),
                watch: LiveGateWatch::default(),
            }
        }
        fn cycle(&mut self, reads: &FakeReads) -> LiveGateCycle {
            live_gate_cycle(
                reads,
                no_findings,
                &CAPTURE_ONLY,
                &mut self.log,
                &mut self.watch,
            )
        }
    }

    /// A stop of the capture the daemon was running cancels, with the same
    /// lines as every live cancel: the capture seen running, then not
    /// running and no longer wanted (an operator's `stop_capture`,
    /// protection turned off, a managed policy). No wait: the first cycle
    /// that reads the stop cancels.
    #[test]
    fn a_stop_of_the_running_capture_cancels() {
        let mut gate = Gate::new();
        let running = gate.cycle(&capture(Ok(true), not_read()));
        assert!(running.violations.is_empty());
        assert_eq!(
            running.news,
            vec!["Live gate: the capture runs; from now on a stop of it, a start or restart of it that fails, or an end of it that nobody asked for cancels the pipeline"]
        );
        assert!(running.log.is_empty(), "{:?}", running.log);
        assert!(gate.cycle(&capture(Ok(true), not_read())).news.is_empty());

        let stopped = gate.cycle(&capture(Ok(false), Ok(false)));
        assert!(stopped.violations.capture_stopped);
        assert!(!stopped.violations.capture_not_restarted);
        assert!(!stopped.violations.is_empty(), "a stop cancels");
        assert_eq!(stopped.violations.capture_refusal, None);
        let mut written = Vec::new();
        let cancel = report_live_gate_cycle(stopped, |line| written.push(line.to_string()))
            .expect("a stop cancels");
        assert_eq!(written.len(), 1, "{written:?}");
        assert_eq!(
            written[0],
            "Live gate: violations found, cancelling the pipeline: the capture this daemon was running stopped (the capture check)"
        );
        assert_eq!(
            cancel.halt_reason(),
            "edamame_posture background daemon: the capture it was running stopped"
        );
    }

    /// A start or restart that failed while the gate runs cancels, with no
    /// wait: the capture seen running, then not running and still wanted
    /// (the core keeps the intent of a start or restart that failed, and
    /// tries it again at its next reconcile). The cancel line says the
    /// capture could not be restarted, not that it was stopped.
    #[test]
    fn a_failed_restart_while_the_gate_runs_cancels() {
        let mut gate = Gate::new();
        for _ in 0..3 {
            let cycle = gate.cycle(&capture(Ok(true), not_read()));
            assert!(cycle.violations.is_empty());
        }

        let failed_restart = gate.cycle(&capture(Ok(false), Ok(true)));
        assert!(failed_restart.violations.capture_not_restarted);
        assert!(!failed_restart.violations.capture_stopped);
        assert_eq!(failed_restart.violations.capture_refusal, None);
        assert!(failed_restart.log.is_empty(), "{:?}", failed_restart.log);
        let mut written = Vec::new();
        let cancel = report_live_gate_cycle(failed_restart, |line| written.push(line.to_string()))
            .expect("a failed restart cancels");
        assert_eq!(
            written,
            vec!["Live gate: violations found, cancelling the pipeline: the capture this daemon was running is not running and could not be restarted: a start or restart of it failed (the capture check)"]
        );
        assert_eq!(
            cancel.halt_reason(),
            "edamame_posture background daemon: the capture it was running could not be restarted"
        );
    }

    /// A restart under way (an interface change, the reconcile's start of a
    /// capture that died, a reload of the record) keeps the capture running
    /// by its record (edamame_core's
    /// `test_a_restart_under_way_and_one_that_worked_read_running`): the
    /// gate cancels nothing, reads no intent and logs nothing, for as many
    /// cycles as the restart lasts.
    #[test]
    fn a_restart_in_progress_does_not_cancel() {
        let mut gate = Gate::new();
        gate.cycle(&capture(Ok(true), not_read()));
        for _ in 0..5 {
            let restarting = capture(Ok(true), Ok(true));
            let cycle = gate.cycle(&restarting);
            assert!(cycle.violations.is_empty(), "a restart under way");
            assert!(!cycle.violations.capture_not_restarted);
            assert!(cycle.news.is_empty() && cycle.log.is_empty());
            assert_eq!(restarting.made("capture_wanted"), 0);
        }
    }

    /// A restart that worked reads running, as before it: nothing to act
    /// on, before, during or after it, and no line.
    #[test]
    fn a_successful_restart_does_not_cancel() {
        let mut gate = Gate::new();
        let before = gate.cycle(&capture(Ok(true), not_read()));
        assert!(before.violations.is_empty());
        for reads in [
            capture(Ok(true), Ok(true)),
            capture(Ok(true), Ok(true)),
            capture(Ok(true), not_read()),
        ] {
            let cycle = gate.cycle(&reads);
            assert!(cycle.violations.is_empty(), "a restart that worked");
            assert!(cycle.news.is_empty() && cycle.log.is_empty());
            assert_eq!(reads.made("capture_wanted"), 0);
        }
    }

    /// The daemon's own shutdown (`background-stop`, a service stop) does
    /// not touch the capture: its record still reads running until the
    /// process ends, and a read the stopping daemon no longer answers is no
    /// stop. A read that fails is a refusal, never a cancel, whichever read
    /// it is.
    #[test]
    fn shutdown_and_read_errors_do_not_cancel() {
        let mut gate = Gate::new();
        gate.cycle(&capture(Ok(true), not_read()));

        // Terminating: the record unchanged.
        assert!(gate
            .cycle(&capture(Ok(true), not_read()))
            .violations
            .is_empty());
        // The RPC server gone: the capture state not answered.
        let gone = gate.cycle(&capture(failed(), not_read()));
        assert!(gone.violations.is_empty());
        assert!(!gone.violations.capture_stopped);
        assert!(
            gone.violations.capture_refusal.as_deref().is_some_and(|r| r
                .contains("could not be read")
                && r.contains("connection refused")),
            "{:?}",
            gone.violations.capture_refusal
        );
        // Not running, and the intent not answered.
        let unknown = gate.cycle(&capture(Ok(false), failed()));
        assert!(unknown.violations.is_empty());
        assert!(!unknown.violations.capture_stopped);
        assert!(
            unknown
                .violations
                .capture_refusal
                .as_deref()
                .is_some_and(|r| r.contains(
                    "whether it was stopped or could not be restarted could not be read"
                )),
            "{:?}",
            unknown.violations.capture_refusal
        );
    }

    fn capture_end(
        interface: &str,
        cause: CaptureEndCauseAPI,
        default_route: bool,
        interfaces_left: u32,
    ) -> CaptureEndAPI {
        CaptureEndAPI {
            interface: interface.to_string(),
            cause,
            cause_text: match cause {
                CaptureEndCauseAPI::InterfaceGone => "the interface is gone",
                CaptureEndCauseAPI::Killed => "the capture was ended by something else",
                _ => "reading the interface kept failing",
            }
            .to_string(),
            at: "2027-01-02T03:04:05Z".to_string(),
            default_route,
            interfaces_left,
        }
    }

    /// A capture whose record reads running, and what of it ended by itself.
    fn running_with_ends(ends: &[CaptureEndAPI]) -> FakeReads {
        FakeReads {
            run: Ok(run_with(ends)),
            ..capture(Ok(true), not_read())
        }
    }

    /// A capture task that something else ended cancels, though the record
    /// reads running and the reconcile started the capture again: the gap is
    /// read from the count. The lines and the reason name the interface, the
    /// cause and the time.
    #[test]
    fn a_killed_capture_cancels_also_when_it_runs_again() {
        let killed = capture_end("eth0", CaptureEndCauseAPI::Killed, true, 0);
        let mut gate = Gate::new();
        assert!(gate.cycle(&running_with_ends(&[])).violations.is_empty());

        let cycle = gate.cycle(&running_with_ends(std::slice::from_ref(&killed)));
        assert!(!cycle.violations.is_empty(), "a killed capture cancels");
        assert!(!cycle.violations.capture_stopped && !cycle.violations.capture_not_restarted);
        let mut written = Vec::new();
        let cancel = report_live_gate_cycle(cycle, |line| written.push(line.to_string()))
            .expect("a killed capture cancels");
        assert_eq!(
            written,
            vec!["Live gate: violations found, cancelling the pipeline: the capture this daemon was running ended by itself: on eth0 at 2027-01-02T03:04:05Z, the capture was ended by something else (the capture check)"]
        );
        assert_eq!(
            cancel.halt_reason(),
            "edamame_posture background daemon: the capture it was running ended by itself: on eth0 at 2027-01-02T03:04:05Z, the capture was ended by something else"
        );

        // One that ended before the gate's first look at the capture counts
        // as well, and each end counts once.
        let mut gate = Gate::new();
        let first = gate.cycle(&running_with_ends(std::slice::from_ref(&killed)));
        assert!(!first.violations.is_empty());
        let next = gate.cycle(&running_with_ends(std::slice::from_ref(&killed)));
        assert!(next.violations.is_empty());
    }

    /// Every cause but an interface that went away counts, whatever is left
    /// captured.
    #[test]
    fn a_capture_that_failed_on_one_interface_cancels() {
        for cause in [
            CaptureEndCauseAPI::ReadFailed,
            CaptureEndCauseAPI::StreamEnded,
            CaptureEndCauseAPI::Killed,
        ] {
            let mut gate = Gate::new();
            let end = capture_end("eth1", cause, false, 3);
            let cycle = gate.cycle(&running_with_ends(&[end]));
            assert!(!cycle.violations.is_empty(), "{cause:?}");
        }
    }

    /// A capture asked to stop on an interface, as every restart asks, is not
    /// among the ends the core counts: the gate cancels nothing.
    #[test]
    fn a_capture_asked_to_end_does_not_cancel() {
        let mut gate = Gate::new();
        gate.cycle(&running_with_ends(&[]));
        let mut reads = running_with_ends(&[]);
        reads.run.as_mut().expect("a run").ended =
            vec![capture_end("eth1", CaptureEndCauseAPI::Asked, true, 0)];
        let cycle = gate.cycle(&reads);
        assert!(cycle.violations.is_empty());
        assert!(cycle.news.is_empty() && cycle.log.is_empty());
    }

    /// A tunnel that closes during the job is a warning, once, with its cause
    /// and time; one that carried the default route, and the last interface
    /// captured, cancel.
    #[test]
    fn an_interface_that_goes_away_warns_unless_the_traffic_went_there() {
        let mut gate = Gate::new();
        gate.cycle(&running_with_ends(&[]));
        let tunnel = capture_end("tun0", CaptureEndCauseAPI::InterfaceGone, false, 2);
        let cycle = gate.cycle(&running_with_ends(std::slice::from_ref(&tunnel)));
        assert!(cycle.violations.is_empty(), "a tunnel that closed warns");
        assert_eq!(
            cycle.news,
            vec!["Live gate: the capture ended on tun0 at 2027-01-02T03:04:05Z, the interface is gone; it did not carry the default route and 2 interface(s) are still captured: nothing is cancelled"]
        );
        let cycle = gate.cycle(&running_with_ends(std::slice::from_ref(&tunnel)));
        assert!(cycle.news.is_empty(), "said once");

        for (what, end) in [
            (
                "the default route",
                capture_end("tun0", CaptureEndCauseAPI::InterfaceGone, true, 2),
            ),
            (
                "the last interface",
                capture_end("eth0", CaptureEndCauseAPI::InterfaceGone, false, 0),
            ),
        ] {
            let mut gate = Gate::new();
            let cycle = gate.cycle(&running_with_ends(&[tunnel.clone(), end]));
            assert_eq!(cycle.violations.capture_ended.ends.len(), 1, "{what}");
            assert!(!cycle.violations.is_empty(), "{what}");
        }
    }

    /// More ends than the core keeps with their cause: those whose cause is
    /// gone cannot be read as harmless.
    #[test]
    fn ends_whose_cause_is_no_longer_kept_cancel() {
        let mut gate = Gate::new();
        gate.cycle(&running_with_ends(&[]));
        let mut reads = running_with_ends(&[capture_end(
            "tun0",
            CaptureEndCauseAPI::InterfaceGone,
            false,
            2,
        )]);
        reads.run.as_mut().expect("a run").unasked_ends = 3;
        let cycle = gate.cycle(&reads);
        assert_eq!(cycle.violations.capture_ended.untold, 2);
        assert!(!cycle.violations.is_empty());
        assert!(cycle
            .violations
            .cancel_reason()
            .contains("2 more end(s) whose cause is no longer kept"));
    }

    /// A read that is not answered, and a capture layer that does not say,
    /// are a refusal of the capture check, never "nothing ended", and the
    /// next answer still tells the end.
    #[test]
    fn an_unknown_end_is_a_refusal_and_is_told_later() {
        let mut not_known = run_with(&[]);
        not_known.known = false;
        not_known.unknown_reason = "the helper did not answer".to_string();
        for (run, says) in [
            (failed(), "could not be read (connection refused)"),
            (Ok(not_known), "is not known: the helper did not answer"),
        ] {
            let mut gate = Gate::new();
            gate.cycle(&running_with_ends(&[]));
            let mut reads = running_with_ends(&[]);
            reads.run = run;
            let cycle = gate.cycle(&reads);
            assert!(cycle.violations.is_empty());
            assert_eq!(cycle.log.len(), 1, "{:?}", cycle.log);
            assert!(cycle.log[0].contains(says), "{:?}", cycle.log);

            let killed = capture_end("eth0", CaptureEndCauseAPI::Killed, false, 1);
            let cycle = gate.cycle(&running_with_ends(&[killed]));
            assert!(!cycle.violations.is_empty());
        }
    }

    /// A capture never seen running arms nothing: one that never started,
    /// or one the daemon stopped before the first cycle, cancels nothing and
    /// reads no intent. A daemon without its own capture
    /// (`--packet-capture` off) runs no capture check.
    #[test]
    fn a_capture_never_seen_running_does_not_cancel() {
        let mut gate = Gate::new();
        for reads in [
            capture(Ok(false), not_read()),
            capture(failed(), not_read()),
            capture(Ok(false), not_read()),
        ] {
            let cycle = gate.cycle(&reads);
            assert!(cycle.violations.is_empty());
            assert!(cycle.news.is_empty() && cycle.log.is_empty());
            assert_eq!(reads.made("capture_wanted"), 0);
            assert_eq!(reads.made("capture_run"), 0);
        }

        let no_capture = LiveGateChecks {
            capture: false,
            ..CAPTURE_ONLY
        };
        let mut watch = LiveGateWatch::default();
        let mut log = RefusalLog::default();
        for capturing in [Ok(true), Ok(false)] {
            let reads = capture(capturing, Ok(false));
            let cycle = live_gate_cycle(&reads, no_findings, &no_capture, &mut log, &mut watch);
            assert!(cycle.violations.is_empty());
            assert_eq!(reads.made("is_capturing"), 0);
            assert_eq!(reads.made("capture_wanted"), 0);
            assert_eq!(reads.made("capture_run"), 0);
        }
    }

    /// The capture state and the whitelist name are read once per cycle,
    /// shared by the capture check and the session checks.
    #[test]
    fn a_cycle_reads_the_capture_state_once() {
        let checks = LiveGateChecks {
            capture: true,
            ..EVERY_CHECK
        };
        let reads = capturing_clean();
        live_gate_cycle(
            &reads,
            || Ok((0, "HIGH/CRITICAL severity".to_string())),
            &checks,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert_eq!(reads.made("is_capturing"), 1);
        assert_eq!(reads.made("whitelist_name"), 1);
    }

    /// The whitelist check names the list it reads in the daemon's log: at
    /// its first read and at each change (a named list, the custom list set
    /// later, none), never at a cycle that reads the same list.
    #[test]
    fn the_whitelist_check_names_the_list_it_reads() {
        let mut watch = LiveGateWatch::default();
        let mut log = RefusalLog::default();
        let only_whitelist = LiveGateChecks {
            whitelist: true,
            blacklist: false,
            findings: false,
            capture: false,
            include_local_traffic: true,
        };
        let mut cycle_with = |name: &str| {
            let mut reads = capturing_clean();
            reads.whitelist = Ok(name.to_string());
            live_gate_cycle(&reads, no_findings, &only_whitelist, &mut log, &mut watch).news
        };
        assert_eq!(
            cycle_with(""),
            vec!["Live gate: the whitelist check reads no whitelist: none is loaded in the daemon, so there is nothing to check until one is set"]
        );
        assert!(cycle_with("").is_empty());
        assert_eq!(
            cycle_with("custom_whitelist"),
            vec!["Live gate: the whitelist check now reads the custom whitelist ('custom_whitelist', set with set-custom-whitelists)"]
        );
        assert!(cycle_with("custom_whitelist").is_empty());
        assert_eq!(
            cycle_with("github_ubuntu"),
            vec![
                "Live gate: the whitelist check now reads whitelist 'github_ubuntu' (a named list)"
            ]
        );

        // A name not answered names nothing.
        let mut unanswered = capturing_clean();
        unanswered.whitelist = failed();
        let cycle = live_gate_cycle(
            &unanswered,
            no_findings,
            &only_whitelist,
            &mut RefusalLog::default(),
            &mut LiveGateWatch::default(),
        );
        assert!(cycle.news.is_empty());
    }

    /// `--agentic-mode off` turns protection off before the daemon starts
    /// its capture: the core's switch stops the capture whoever started
    /// it, so the other order left an `off` daemon without its capture.
    /// Only `off` is a step here; a capture step comes last.
    #[test]
    fn protection_off_comes_before_the_capture_start() {
        assert_eq!(
            start_steps("off", true),
            vec![StartStep::ProtectionOff, StartStep::Capture]
        );
        assert_eq!(start_steps("off", false), vec![StartStep::ProtectionOff]);
        for mode in ["disabled", "analyze", "auto"] {
            assert_eq!(start_steps(mode, true), vec![StartStep::Capture], "{mode}");
            assert!(start_steps(mode, false).is_empty(), "{mode}");
        }
    }

    /// The daemon's start runs the steps in `start_steps`' order: the
    /// step that turns protection off before the one that starts its
    /// capture (`run_start_steps`, the loop `background_process` runs).
    #[test]
    fn the_daemon_start_runs_protection_off_before_its_capture() {
        let mut ran = Vec::new();
        run_start_steps("off", true, |step| ran.push(step));
        assert_eq!(ran, vec![StartStep::ProtectionOff, StartStep::Capture]);
        for (mode, capture) in [("auto", true), ("off", false), ("disabled", false)] {
            let mut ran = Vec::new();
            run_start_steps(mode, capture, |step| ran.push(step));
            assert_eq!(ran, start_steps(mode, capture), "{mode} {capture}");
        }
    }

    /// The live gate's capture check follows `--packet-capture`: a daemon
    /// that starts no capture has none of its own to see stopped. The other
    /// checks follow their own option.
    #[test]
    fn the_live_capture_check_follows_packet_capture() {
        for packet_capture in [false, true] {
            let checks = LiveGateChecks::of_start(true, false, true, packet_capture, false);
            assert_eq!(checks.capture, packet_capture);
            assert!(checks.whitelist && !checks.blacklist && checks.findings);
            assert!(!checks.include_local_traffic);
        }
        let checks = LiveGateChecks::of_start(false, true, false, false, true);
        assert!(!checks.whitelist && checks.blacklist && !checks.findings && !checks.capture);
        assert!(checks.include_local_traffic);
        // The line the daemon logs at start says what the capture check
        // does: a start or restart that fails cancels
        // (`CaptureCheck::NotRestarted`).
        assert_eq!(
            CAPTURE_CHECK_START_LINE,
            "Live gate: once the capture this daemon runs is seen running, a stop of it, a start or restart of it that fails, or an end of it on an interface that nobody asked for (also when it runs again) cancels the pipeline; a restart under way, one that worked and the daemon's own shutdown do not, and an interface that goes away is a warning unless it carried the default route or none is left captured"
        );
    }

    /// Every start (the interactive commands, the daemon process, the
    /// service) goes through `whitelist_check_at_start`: `--fail-on-whitelist`
    /// without `--whitelist` starts and says which list the check reads; with
    /// a name it names it; without `--cancel-on-violation` it says so, and
    /// that no live gate runs; without the check it says nothing. Until
    /// 2.3.4 the first case refused to start.
    #[test]
    fn a_start_without_a_whitelist_name_is_not_refused() {
        let unnamed = whitelist_check_at_start(true, true, "").expect("the check is announced");
        assert!(unnamed.contains("without --whitelist"), "{unnamed}");
        assert!(unnamed.contains("the live gate checks"), "{unnamed}");
        assert!(
            unnamed.contains("nothing to check until one is set"),
            "{unnamed}"
        );
        let named = whitelist_check_at_start(true, true, "github_ubuntu").expect("announced");
        assert!(named.contains("'github_ubuntu' from the start"), "{named}");
        assert!(named.contains("the live gate checks"), "{named}");
        // Without --cancel-on-violation: the same list named, no live gate.
        let unnamed = whitelist_check_at_start(true, false, "").expect("announced");
        assert!(
            unnamed.contains("without --whitelist")
                && unnamed.contains("no live gate runs")
                && unnamed.contains("nothing to check until one is set"),
            "{unnamed}"
        );
        let named = whitelist_check_at_start(true, false, "github_ubuntu").expect("announced");
        assert!(
            named.contains("'github_ubuntu' from the start") && named.contains("no live gate runs"),
            "{named}"
        );
        assert_eq!(whitelist_check_at_start(false, true, ""), None);
        assert_eq!(
            whitelist_check_at_start(false, false, "github_ubuntu"),
            None
        );
    }

    /// Each start command (`background-start`, `background-start-disconnected`,
    /// `foreground-start`) reads its whitelist settings through
    /// `start_whitelist_settings` and accepts `--fail-on-whitelist` without
    /// `--whitelist`, with or without `--cancel-on-violation`: the setting
    /// stays on and the start writes the line, never a refusal. A name
    /// implies the check. The daemon process (`background_process`) and the
    /// service (`ServiceConfig`, `whitelist_implies_fail_on_whitelist`) take
    /// the settings as values and write the same line.
    #[test]
    #[serial_test::serial(process_env)]
    fn every_start_command_accepts_fail_on_whitelist_without_a_name() {
        let parse = |args: Vec<&str>| {
            let matches = crate::cli::build_cli()
                .try_get_matches_from(args.clone())
                .unwrap_or_else(|e| panic!("{args:?}: {e}"));
            let (_, sub_matches) = matches.subcommand().expect("a subcommand");
            start_whitelist_settings(sub_matches)
        };
        for sub in [
            "background-start",
            "background-start-disconnected",
            "foreground-start",
        ] {
            for cancel in [false, true] {
                let mut args = vec!["edamame_posture", sub, "--fail-on-whitelist"];
                if cancel {
                    args.push("--cancel-on-violation");
                }
                let (name, fail_on_whitelist) = parse(args);
                assert_eq!((name.as_str(), fail_on_whitelist), ("", true), "{sub}");
                let line = whitelist_check_at_start(fail_on_whitelist, cancel, &name)
                    .unwrap_or_else(|| panic!("{sub}: the start says nothing"));
                assert!(line.contains("without --whitelist"), "{sub}: {line}");
            }
            let (name, fail_on_whitelist) =
                parse(vec!["edamame_posture", sub, "--whitelist", "github_ubuntu"]);
            assert_eq!(
                (name.as_str(), fail_on_whitelist),
                ("github_ubuntu", true),
                "{sub}"
            );
            assert_eq!(
                parse(vec!["edamame_posture", sub]),
                (String::new(), false),
                "{sub}"
            );
        }
    }

    /// The news rule: start, change, end, once each; a reason whose
    /// duration alone moved is the same reason; any other number is not.
    #[test]
    fn refusal_log_logs_news_only() {
        let mut log = RefusalLog::default();
        let withheld = |secs: u32| {
            vec![(
                LiveCheck::AttackPatterns,
                format!("adjudication withheld for {secs}s"),
            )]
        };
        assert_eq!(log.note(&withheld(130)).len(), 1);
        assert!(log.note(&withheld(140)).is_empty(), "only the wait grew");
        assert!(log.note(&withheld(1400)).is_empty(), "a longer wait");
        let changed = log.note(&[(LiveCheck::AttackPatterns, "the detector is off".to_string())]);
        assert_eq!(changed.len(), 1);
        assert!(changed[0].contains("still certifies nothing, now: the detector is off"));
        let ended = log.note(&[]);
        assert_eq!(
            ended,
            vec!["Live gate: the attack pattern check certifies again"]
        );
        assert!(log.note(&[]).is_empty(), "the end is logged once");

        // Another error code is another reason.
        let rpc = |code: u32| {
            vec![(
                LiveCheck::Blacklist,
                format!("the blacklisted sessions could not be read (os error {code}): none can be ruled out"),
            )]
        };
        assert_eq!(log.note(&rpc(61)).len(), 1);
        assert!(log.note(&rpc(61)).is_empty());
        let changed = log.note(&rpc(13));
        assert_eq!(changed.len(), 1, "a new error code is logged");
        assert!(changed[0].contains("os error 13"), "{changed:?}");
    }

    #[test]
    fn reason_shape_folds_durations_only() {
        for (first, second) in [
            ("withheld for 130s (x)", "withheld for 140s (x)"),
            ("no answer within 5 minutes", "no answer within 6 minutes"),
            ("waited 1.5 s", "waited 2.25 s"),
            ("after 250ms", "after 900ms"),
            ("for 2h", "for 3h"),
        ] {
            assert_eq!(
                reason_shape(first),
                reason_shape(second),
                "{first} / {second}"
            );
        }
        for (first, second) in [
            ("os error 61", "os error 13"),
            ("127.0.0.1:443 refused", "127.0.0.1:8443 refused"),
            ("whitelist 'ci-1' is active", "whitelist 'ci-2' is active"),
            ("ipv4 at 10.0.0.1", "ipv4 at 10.0.0.2"),
            ("12 sessions", "13 sessions"),
            ("5 mice", "6 mice"),
        ] {
            assert_ne!(
                reason_shape(first),
                reason_shape(second),
                "{first} / {second}"
            );
        }
        assert_eq!(reason_shape("withheld for 130s"), "withheld for #s");
        assert_eq!(reason_shape("os error 61"), "os error 61");
    }
}
