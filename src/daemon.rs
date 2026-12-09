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
) {
    let whitelist_display = if whitelist_name.is_empty() {
        "<none>"
    } else {
        whitelist_name.as_str()
    };

    info!(
        "Starting background process with user: {}, domain: {}, lan_scanning: {}, packet_capture: {}, whitelist: {}, fail_on_whitelist: {}, fail_on_blacklist: {}, fail_on_findings: {}, local_traffic: {}",
        user, domain, lan_scanning, packet_capture, whitelist_display, fail_on_whitelist, fail_on_blacklist, fail_on_findings, local_traffic
    );

    if fail_on_whitelist && whitelist_name.is_empty() {
        error!(
            "Whitelist fail handling requires a whitelist name. Provide --whitelist <NAME> when enabling --fail-on-whitelist."
        );
        crate::exit_process(ERROR_CODE_PARAM);
    }

    // Before anything starts: a mode the organization's lock refuses is an
    // error, never a daemon running without the loops it was asked for.
    exit_if_managed_policy_refuses(&agentic_mode);

    info!(
        "Live violation settings -> whitelist: {}, blacklist: {}, vulnerability_findings: {}, cancel_on_violation: {}",
        fail_on_whitelist, fail_on_blacklist, fail_on_findings, cancel_on_violation
    );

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
    if cancel_on_violation && (fail_on_whitelist || fail_on_blacklist) {
        info!(
            "Live session checks: count sessions active since {} ({}); older sessions the daemon holds are logged as warnings",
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
                error!("Hub enrollment did not complete: {}", outcome);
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

    if packet_capture {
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
    } else {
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
    info!("Connecting to domain...");
    connect_domain();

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
    // `--agentic-mode off` is the explicit opposite: it turns agentic
    // protection off (the Assistant and both detection engines) through the
    // daemon's RPC, the same switch as the app's protection button.
    let agentic_enabled = agentic_mode != "disabled" && agentic_mode != "off";
    if agentic_mode == "off" {
        info!("AI Assistant mode 'off': turning agentic protection off");
        if !crate::background::background_turn_agentic_protection_off() {
            // A lock that appeared since the start-up check refuses the
            // same way.
            exit_if_managed_policy_refuses(&agentic_mode);
            warn!("Failed to turn agentic protection off");
        }
    } else if agentic_enabled {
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

    // Loop forever as background process is running
    let mut violation_check_counter = 0u64;
    const VIOLATION_CHECK_INTERVAL: u64 = 10; // seconds (reduced from 30 for faster response)
    let mut live_gate = LiveGateState::default();
    let mut refusal_log = RefusalLog::default();
    let checks = LiveGateChecks {
        whitelist: fail_on_whitelist,
        blacklist: fail_on_blacklist,
        findings: fail_on_findings,
        include_local_traffic: local_traffic,
        scope: gate_since,
    };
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
            );
            // The cycle's lines go to the daemon's log, which the action
            // collects (stdout and stderr are /dev/null in background mode):
            // a check that cannot certify, when it is news (`RefusalLog`),
            // and the reason of a cancel.
            if let Some(violations) = report_live_gate_cycle(cycle, |line| warn!("{}", line)) {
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
                println!("Live violations detected by background daemon. Attempting to cancel CI pipeline...");
                let reason = if violations.vulnerability_findings > 0 {
                    "edamame_posture background daemon detected vulnerability findings"
                } else {
                    "edamame_posture background daemon detected policy violations"
                };
                if let Err(e) = halt_ci_pipeline(reason) {
                    warn!("Live gate: the pipeline could not be cancelled: {}", e);
                    eprintln!("Failed to cancel pipeline: {}", e);
                }
                crate::exit_process(ERROR_CODE_MISMATCH);
            }
        }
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
    /// Sessions a check found but left out: last active before the gate's
    /// scope start (`LiveGateChecks::scope`). They cancel nothing and are
    /// logged once each.
    older_sessions: Vec<(LiveCheck, SessionInfoAPI)>,
}

impl PolicyViolations {
    fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.vulnerability_findings == 0
    }

    /// Every check that certifies nothing this cycle, with its reason. A
    /// refusal is never read as clean, never hides the violations found
    /// alongside it, and cancels nothing by itself.
    fn refusals(&self) -> Vec<(LiveCheck, String)> {
        [
            (LiveCheck::Whitelist, &self.whitelist_refusal),
            (LiveCheck::Blacklist, &self.blacklist_refusal),
            (LiveCheck::AttackPatterns, &self.detector_refusal),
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
    include_local_traffic: bool,
    /// Where the session checks' scope starts (`GateSince::for_this_daemon`,
    /// the findings check's too): a session last active before it cancels
    /// nothing.
    scope: crate::gate_scope::GateSince,
}

/// A check of the live gate, as its log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LiveCheck {
    Whitelist,
    Blacklist,
    AttackPatterns,
}

impl LiveCheck {
    const ALL: [LiveCheck; 3] = [
        LiveCheck::Whitelist,
        LiveCheck::Blacklist,
        LiveCheck::AttackPatterns,
    ];

    fn label(self) -> &'static str {
        match self {
            LiveCheck::Whitelist => "the whitelist check",
            LiveCheck::Blacklist => "the blacklist check",
            LiveCheck::AttackPatterns => "the attack pattern check",
        }
    }
}

/// What each live-gate check could not certify, logged as news: when a
/// refusal starts, when its reason changes, and once when it ends; never
/// every cycle. A reason that differs only in a duration (a wait that
/// grows) is the same reason (`reason_shape`). The sessions a check left
/// out as older than its scope are logged once each (`note_older`).
#[derive(Default)]
struct RefusalLog {
    current: std::collections::BTreeMap<LiveCheck, String>,
    older_logged: std::collections::BTreeSet<(LiveCheck, String)>,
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

    /// The lines for the sessions left out as older than `scope` that were
    /// not logged yet, one per check and session uid.
    fn note_older(
        &mut self,
        older: &[(LiveCheck, SessionInfoAPI)],
        scope: &crate::gate_scope::GateSince,
    ) -> Vec<String> {
        older
            .iter()
            .filter(|(check, session)| self.older_logged.insert((*check, session.uid.clone())))
            .map(|(check, session)| {
                format!(
                    "Live gate: {} leaves out a session last active before {} ({}): {}. It does not cancel the pipeline.",
                    check.label(),
                    scope.since.to_rfc3339(),
                    scope.origin,
                    crate::gate_scope::describe_session(session)
                )
            })
            .collect()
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

/// One live-gate check: the violations to act on and the lines to log
/// (`RefusalLog`).
struct LiveGateCycle {
    violations: PolicyViolations,
    log: Vec<String>,
}

fn live_gate_cycle(
    reads: &impl LiveSessionReads,
    findings: impl FnOnce() -> Result<(u64, String), String>,
    checks: &LiveGateChecks,
    refusal_log: &mut RefusalLog,
) -> LiveGateCycle {
    let violations = collect_policy_violations(reads, findings, checks);
    let mut log = refusal_log.note(&violations.refusals());
    log.extend(refusal_log.note_older(&violations.older_sessions, &checks.scope));
    LiveGateCycle { violations, log }
}

/// Writes a cycle's lines through `log` (the daemon's `warn!`), and returns
/// the violations the loop cancels on, after writing the cancel's reason
/// (`PolicyViolations::cancel_reason`). `None`: nothing to cancel on.
fn report_live_gate_cycle(
    cycle: LiveGateCycle,
    mut log: impl FnMut(&str),
) -> Option<PolicyViolations> {
    for line in &cycle.log {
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
    /// Found, but last active before the scope start: no violation.
    older: Vec<(LiveCheck, SessionInfoAPI)>,
}

/// Fails closed, as `get-sessions` does, each check on its own: a read the
/// daemon did not answer is a refusal of the check that needed it, never
/// of the others. The blacklisted sessions are read whatever the capture
/// (on, off, or its state unanswered): the daemon keeps those it saw when
/// the capture stops, and a session it holds is a violation; only "none"
/// needs a running capture. The whitelist check refuses without a capture
/// (`whitelist_gate`): the daemon serves no whitelist state then. A session
/// either check finds counts only when it was active at or after the
/// scope start, or cannot be dated (`gate_scope::scope_sessions`); an older
/// one is set aside, and "none" in the scope needs the capture as "none"
/// does.
fn collect_session_violations(
    reads: &impl LiveSessionReads,
    live_checks: &LiveGateChecks,
) -> SessionChecks {
    let mut checks = SessionChecks::default();
    if !live_checks.whitelist && !live_checks.blacklist {
        return checks;
    }
    let since = live_checks.scope.since;
    let capturing = reads.is_capturing();

    if live_checks.whitelist {
        match whitelist_violations(reads, &capturing, live_checks.include_local_traffic) {
            Ok(non_conforming) => {
                let scoped = crate::gate_scope::scope_sessions(non_conforming, since);
                checks.non_conforming = scoped.current.len();
                checks.sessions.extend(scoped.current);
                checks.older.extend(
                    scoped
                        .older
                        .into_iter()
                        .map(|session| (LiveCheck::Whitelist, session)),
                );
            }
            Err(refusal) => checks.whitelist_refusal = Some(refusal),
        }
    }

    if live_checks.blacklist {
        match reads.blacklisted_sessions() {
            Ok(mut blacklisted) => {
                if !live_checks.include_local_traffic {
                    blacklisted = filter_global_sessions(blacklisted);
                }
                let scoped = crate::gate_scope::scope_sessions(blacklisted, since);
                checks.older.extend(
                    scoped
                        .older
                        .into_iter()
                        .map(|session| (LiveCheck::Blacklist, session)),
                );
                if !scoped.current.is_empty() {
                    checks.blacklisted = scoped.current.len();
                    checks.sessions.extend(scoped.current);
                } else {
                    match &capturing {
                        Ok(true) => {}
                        Ok(false) => {
                            checks.blacklist_refusal = Some(
                                crate::background::capture_off_refusal("blacklisted", Some(since)),
                            )
                        }
                        Err(e) => {
                            checks.blacklist_refusal = Some(format!(
                                "the capture state could not be read ({}): no blacklisted session active since {} is known, but none can be ruled out",
                                e,
                                since.to_rfc3339()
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
    let sessions = collect_session_violations(reads, checks);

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
        older_sessions: sessions.older,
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

        info!(
            "Attempting to cancel GitLab pipeline {} for project {} (reason: {})",
            pipeline_id, project_id, reason
        );

        let url = format!(
            "https://gitlab.com/api/v4/projects/{}/pipelines/{}/cancel",
            project_id, pipeline_id
        );

        let mut curl = std::process::Command::new("curl");
        curl.args([
            "-s",
            "-X",
            "POST",
            "-H",
            &format!("PRIVATE-TOKEN: {}", token),
            &url,
        ]);
        with_caller_path(&mut curl);
        let status = curl
            .status()
            .map_err(|e| format!("Failed to execute 'curl' command: {}", e))?;

        if status.success() {
            info!("GitLab pipeline cancelled successfully");
        } else {
            return Err(format!(
                "Failed to cancel GitLab pipeline (exit code = {:?})",
                status.code()
            ));
        }
    } else {
        info!(
            "Pipeline cancellation requested (reason: {}), but no supported CI environment detected.",
            reason
        );
    }

    Ok(())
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
    if fail_on_whitelist && whitelist_name.is_empty() {
        eprintln!(
            "Whitelist checks require a whitelist name. Provide --whitelist <NAME> when enabling --check-whitelist."
        );
        std::process::exit(ERROR_CODE_PARAM);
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
                cmd_pwstr,                // lpCommandLine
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
/// Created (mode 0640 under the umask below), locked and filled with its pid
/// by the supervisor, which holds the lock for its lifetime: a second
/// supervisor started meanwhile fails. Nothing reads it.
#[cfg(unix)]
const DAEMON_PID_FILE: &str = "/tmp/edamame_posture.pid";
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
    std::process::exit(supervise(
        std::path::Path::new(DAEMON_PID_FILE),
        &mut daemon,
    ))
}

/// Take `pid_file`'s lock (a supervisor already holding it fails this one),
/// detach from the caller's standard streams, record this process's pid, then
/// run `daemon` and wait for it, so the daemon is reaped and the lock held
/// while it runs. Returns the supervisor's exit code: 0 once the daemon has
/// exited, whatever its status, 1 when it could not supervise.
#[cfg(unix)]
fn supervise(pid_file: &std::path::Path, daemon: &mut std::process::Command) -> i32 {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    // Opened close-on-exec (std's default): the daemon does not inherit the
    // descriptor, so the lock lives exactly as long as this process.
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o666)
        .open(pid_file)
    {
        Ok(file) => file,
        Err(e) => {
            eprintln!(
                "Error daemonizing: unable to open pid file {}: {}",
                pid_file.display(),
                e
            );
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
    if file
        .set_len(0)
        .and_then(|_| file.write_all(format!("{}\n", std::process::id()).as_bytes()))
        .is_err()
    {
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
        // 0666 under the detached umask (027), as the daemonize crate made it.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pid_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "pid file mode {:o}", mode);

        // The supervisor exits 0 once its daemon has, releasing the lock.
        assert_eq!(first.wait().unwrap().code(), Some(0));
        assert_eq!(
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let _ = std::fs::remove_file(&pid_file);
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
        whitelist: Result<String, String>,
        conformance: Result<bool, String>,
        lan: Result<Vec<SessionInfoAPI>, String>,
        blacklisted: Result<Vec<SessionInfoAPI>, String>,
    }

    impl LiveSessionReads for FakeReads {
        fn is_capturing(&self) -> Result<bool, String> {
            self.capturing.clone()
        }
        fn whitelist_name(&self) -> Result<String, String> {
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

    /// The capture is off; the daemon holds no blacklisted session.
    fn capture_off() -> FakeReads {
        FakeReads {
            capturing: Ok(false),
            whitelist: Ok("custom_whitelist".to_string()),
            conformance: not_read(),
            lan: not_read(),
            blacklisted: Ok(Vec::new()),
        }
    }

    fn capturing_clean() -> FakeReads {
        FakeReads {
            capturing: Ok(true),
            whitelist: Ok("custom_whitelist".to_string()),
            conformance: Ok(true),
            lan: not_read(),
            blacklisted: Ok(Vec::new()),
        }
    }

    fn scope_from(since: &str) -> crate::gate_scope::GateSince {
        crate::gate_scope::GateSince {
            since: crate::gate_scope::UtcTime::parse_rfc3339(since).expect("a time"),
            origin: "this job's setup",
        }
    }

    /// The session checks asked for, scoped from before any session of
    /// these tests; no findings check.
    fn asked(whitelist: bool, blacklist: bool, include_local_traffic: bool) -> LiveGateChecks {
        LiveGateChecks {
            whitelist,
            blacklist,
            findings: false,
            include_local_traffic,
            scope: scope_from("1970-01-01T00:00:00Z"),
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
        let checks = collect_session_violations(&capture_off(), &asked(true, false, true));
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
            let checks = collect_session_violations(&none_active, &asked(true, false, true));
            assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());
        }

        let mut no_state = capturing_clean();
        no_state.capturing = failed();
        let checks = collect_session_violations(&no_state, &asked(true, false, true));
        refusal_says(
            &checks.whitelist_refusal,
            &["capture state could not be read", "connection refused"],
        );

        let mut no_name = capturing_clean();
        no_name.whitelist = failed();
        let checks = collect_session_violations(&no_name, &asked(true, false, true));
        refusal_says(
            &checks.whitelist_refusal,
            &["active whitelist could not be read"],
        );

        let mut no_conformance = capturing_clean();
        no_conformance.conformance = failed();
        let checks = collect_session_violations(&no_conformance, &asked(true, false, true));
        refusal_says(
            &checks.whitelist_refusal,
            &["did not answer the whitelist check"],
        );

        let mut no_list = capturing_clean();
        no_list.conformance = Ok(false);
        no_list.lan = failed();
        let checks = collect_session_violations(&no_list, &asked(true, false, true));
        assert!(checks.sessions.is_empty());
        refusal_says(&checks.whitelist_refusal, &["could not be read"]);

        // Clean.
        let checks = collect_session_violations(&capturing_clean(), &asked(true, false, true));
        assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());

        // Violation: the non-conforming session is listed and counted.
        let mut violation = capturing_clean();
        violation.conformance = Ok(false);
        violation.lan = Ok(vec![
            session("conforming", WhitelistState::Conforming),
            session("outside", WhitelistState::NonConforming),
        ]);
        let checks = collect_session_violations(&violation, &asked(true, false, true));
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
        let checks = collect_session_violations(&capture_off(), &asked(false, true, true));
        assert!(checks.sessions.is_empty());
        refusal_says(
            &checks.blacklist_refusal,
            &["capture is not running", "blacklisted"],
        );

        for capturing in [Ok(true), Ok(false), failed()] {
            let mut held = capture_off();
            held.capturing = capturing.clone();
            held.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
            let checks = collect_session_violations(&held, &asked(false, true, true));
            assert_eq!(checks.blacklist_refusal, None, "{capturing:?}");
            assert_eq!(checks.sessions.len(), 1, "{capturing:?}");
            assert_eq!(checks.sessions[0].uid, "held");
            assert_eq!((checks.non_conforming, checks.blacklisted), (0, 1));
        }

        // The capture state unanswered and none held: a refusal.
        let mut unknown = capture_off();
        unknown.capturing = failed();
        let checks = collect_session_violations(&unknown, &asked(false, true, true));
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
            let checks = collect_session_violations(&no_list, &asked(false, true, true));
            assert!(checks.sessions.is_empty());
            refusal_says(
                &checks.blacklist_refusal,
                &[
                    "blacklisted sessions could not be read",
                    "connection refused",
                ],
            );
        }

        let checks = collect_session_violations(&capturing_clean(), &asked(false, true, true));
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
        let checks = collect_session_violations(&local_only, &asked(false, true, false));
        assert!(checks.sessions.is_empty());
        refusal_says(&checks.blacklist_refusal, &["capture is not running"]);

        // The same list with local traffic included: a violation.
        let checks = collect_session_violations(&local_only, &asked(false, true, true));
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.sessions.len(), 1);

        // Capture on, only local sessions held: clean.
        let mut capturing_local = capturing_clean();
        capturing_local.blacklisted = Ok(vec![local.clone()]);
        let checks = collect_session_violations(&capturing_local, &asked(false, true, false));
        assert!(checks.sessions.is_empty() && checks.blacklist_refusal.is_none());

        // A global session held beside it: a violation, the local one left out.
        let mut both = capture_off();
        both.blacklisted = Ok(vec![local, global]);
        let checks = collect_session_violations(&both, &asked(false, true, false));
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.sessions.len(), 1);
        assert_eq!(checks.sessions[0].uid, "global");
    }

    /// No check asked for reads nothing.
    #[test]
    fn live_session_checks_read_nothing_unasked() {
        let unread = FakeReads {
            capturing: not_read(),
            whitelist: not_read(),
            conformance: not_read(),
            lan: not_read(),
            blacklisted: not_read(),
        };
        let checks = collect_session_violations(&unread, &asked(false, false, true));
        assert!(checks.sessions.is_empty());
        assert!(checks.whitelist_refusal.is_none() && checks.blacklist_refusal.is_none());
    }

    /// A session with the given whitelist state, started at `start` and last
    /// active at `last_activity`.
    fn session_at(
        uid: &str,
        state: WhiteListStateAPI,
        start: &str,
        last_activity: &str,
    ) -> SessionInfoAPI {
        let mut session =
            crate::gate_scope::test_sessions::session_active(uid, start, last_activity);
        session.is_whitelisted = state;
        session
    }

    /// The session checks with this job's scope (from 08:00).
    fn scoped(whitelist: bool, blacklist: bool) -> LiveGateChecks {
        LiveGateChecks {
            scope: scope_from("2026-09-29T08:00:00Z"),
            ..asked(whitelist, blacklist, true)
        }
    }

    /// On a persistent runner the daemon holds the sessions of earlier jobs.
    /// A blacklisted or non-conforming session last active before the
    /// scope start is set aside and cancels nothing; one active at or after
    /// it counts, one opened before it and still active after it included,
    /// and so does one that cannot be dated. "None" in the scope still needs
    /// the capture.
    #[test]
    fn live_session_checks_count_only_sessions_active_in_their_scope() {
        let older = || {
            session_at(
                "earlier-job",
                WhiteListStateAPI::NonConforming,
                "2026-09-29T07:00:00Z",
                "2026-09-29T07:59:59Z",
            )
        };
        let carries_on = session_at(
            "carries-on",
            WhiteListStateAPI::NonConforming,
            "2026-09-29T07:00:00Z",
            "2026-09-29T08:00:30Z",
        );
        let undated = session_at(
            "undated",
            WhiteListStateAPI::NonConforming,
            "2026-09-29T07:00:00Z",
            "not reported",
        );

        // An older blacklisted session held, the capture on: nothing to
        // cancel, nothing refused, the session set aside.
        let mut held = capturing_clean();
        held.blacklisted = Ok(vec![older()]);
        let checks = collect_session_violations(&held, &scoped(false, true));
        assert!(checks.sessions.is_empty());
        assert_eq!(checks.blacklisted, 0);
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.older.len(), 1);
        assert_eq!(checks.older[0].0, LiveCheck::Blacklist);
        assert_eq!(checks.older[0].1.uid, "earlier-job");

        // The same with the capture off: no session in the scope is known,
        // and none can be ruled out.
        let mut held_off = capture_off();
        held_off.blacklisted = Ok(vec![older()]);
        let checks = collect_session_violations(&held_off, &scoped(false, true));
        assert!(checks.sessions.is_empty());
        refusal_says(
            &checks.blacklist_refusal,
            &[
                "capture is not running",
                "active since 2026-09-29T08:00:00Z",
            ],
        );

        // Still active in the scope, or undated: a violation, with the
        // capture on or off.
        for current in [carries_on.clone(), undated.clone()] {
            for mut reads in [capturing_clean(), capture_off()] {
                reads.blacklisted = Ok(vec![older(), current.clone()]);
                let checks = collect_session_violations(&reads, &scoped(false, true));
                assert_eq!(checks.blacklisted, 1, "{}", current.uid);
                assert_eq!(checks.sessions[0].uid, current.uid);
                assert_eq!(checks.blacklist_refusal, None);
                assert_eq!(checks.older.len(), 1);
            }
        }

        // The whitelist check: only the sessions outside the whitelist that
        // were active in the scope count.
        let mut outside = capturing_clean();
        outside.conformance = Ok(false);
        outside.lan = Ok(vec![older(), carries_on.clone(), undated.clone()]);
        let checks = collect_session_violations(&outside, &scoped(true, false));
        assert_eq!(checks.non_conforming, 2);
        let uids: Vec<_> = checks.sessions.iter().map(|s| s.uid.as_str()).collect();
        assert_eq!(uids, ["carries-on", "undated"]);
        assert_eq!(checks.older.len(), 1);
        assert_eq!(checks.older[0].0, LiveCheck::Whitelist);

        let mut only_older = capturing_clean();
        only_older.conformance = Ok(false);
        only_older.lan = Ok(vec![older()]);
        let checks = collect_session_violations(&only_older, &scoped(true, false));
        assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());
        assert_eq!(checks.older.len(), 1);

        // Without a scope that starts after it, the same session counts.
        let checks = collect_session_violations(&held, &asked(false, true, true));
        assert_eq!(checks.blacklisted, 1);
        assert!(checks.older.is_empty());
    }

    /// A cycle with an older session held cancels nothing and logs the
    /// session once, without its command line; a session active in the
    /// scope cancels.
    #[test]
    fn a_live_gate_cycle_logs_an_older_session_once_and_cancels_on_a_current_one() {
        let checks = LiveGateChecks {
            findings: false,
            ..scoped(true, true)
        };
        let mut older = session_at(
            "earlier-job",
            WhiteListStateAPI::Unknown,
            "2026-09-29T07:00:00Z",
            "2026-09-29T07:30:00Z",
        );
        let mut l7 = edamame_core::api::api_flodbadd::SessionL7API::from(
            flodbadd::sessions::SessionL7::default(),
        );
        l7.process_name = "curl".to_string();
        l7.cmd = vec!["curl".to_string(), "--secret-argv".to_string()];
        older.l7 = Some(l7);
        let mut held = capturing_clean();
        held.blacklisted = Ok(vec![older.clone()]);
        let mut log = RefusalLog::default();

        let cycle = live_gate_cycle(&held, || unreachable!(), &checks, &mut log);
        assert!(
            cycle.violations.is_empty(),
            "an older session cancels nothing"
        );
        assert_eq!(cycle.log.len(), 1, "{:?}", cycle.log);
        let line = &cycle.log[0];
        assert!(line.contains("the blacklist check leaves out a session last active before 2026-09-29T08:00:00Z (this job's setup)"), "{line}");
        assert!(
            line.contains("earlier-job") && line.contains("process curl"),
            "{line}"
        );
        assert!(!line.contains("--secret-argv"), "{line}");

        // The next cycles: logged once.
        let cycle = live_gate_cycle(&held, || unreachable!(), &checks, &mut log);
        assert!(
            cycle.violations.is_empty() && cycle.log.is_empty(),
            "{:?}",
            cycle.log
        );

        // A session active since the scope start held beside it: a cancel.
        held.blacklisted = Ok(vec![
            older,
            session_at(
                "this-job",
                WhiteListStateAPI::Unknown,
                "2026-09-29T08:05:00Z",
                "2026-09-29T08:06:00Z",
            ),
        ]);
        let cycle = live_gate_cycle(&held, || unreachable!(), &checks, &mut log);
        assert_eq!(cycle.violations.blacklisted, 1);
        assert_eq!(cycle.violations.sessions[0].uid, "this-job");
        assert!(cycle.log.is_empty(), "{:?}", cycle.log);
    }

    /// Every check, with a scope that starts before any session of these
    /// tests.
    fn every_check() -> LiveGateChecks {
        LiveGateChecks {
            whitelist: true,
            blacklist: true,
            findings: true,
            include_local_traffic: true,
            scope: scope_from("1970-01-01T00:00:00Z"),
        }
    }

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
            &every_check(),
            &mut RefusalLog::default(),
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
            whitelist: failed(),
            conformance: failed(),
            lan: failed(),
            blacklisted: failed(),
        };
        let cycle = live_gate_cycle(
            &down,
            two_findings,
            &every_check(),
            &mut RefusalLog::default(),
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
            &every_check(),
            &mut RefusalLog::default(),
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
            &every_check(),
            &mut RefusalLog::default(),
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

        // Capture off, nothing held, detector off: three refusals, no cancel.
        let cycle = live_gate_cycle(&capture_off(), detector_off, &every_check(), &mut log);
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
        let cycle = live_gate_cycle(&capture_off(), detector_off, &every_check(), &mut log);
        assert!(cycle.log.is_empty(), "{:?}", cycle.log);

        // The capture state unanswered: both session checks still refuse,
        // for another reason; the detector's refusal is unchanged.
        let mut no_state = capture_off();
        no_state.capturing = failed();
        let cycle = live_gate_cycle(&no_state, detector_off, &every_check(), &mut log);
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
        let cycle = live_gate_cycle(&held, detector_off, &every_check(), &mut log);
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
            &every_check(),
            &mut log,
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
            include_local_traffic: true,
            scope: scope_from("1970-01-01T00:00:00Z"),
        };
        let cycle = live_gate_cycle(
            &capturing_clean(),
            || -> Result<(u64, String), String> { panic!("findings not asked for") },
            &only_blacklist,
            &mut RefusalLog::default(),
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
        let cycle = live_gate_cycle(&capture_off(), detector_off, &every_check(), &mut log);
        let expected = cycle.log.clone();
        assert_eq!(expected.len(), 3);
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
        let cycle = live_gate_cycle(&held, two_findings, &every_check(), &mut log);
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

        // Findings alone: the reason names only the attack pattern check.
        let cycle = live_gate_cycle(
            &capturing_clean(),
            two_findings,
            &every_check(),
            &mut RefusalLog::default(),
        );
        let mut written = Vec::new();
        assert!(report_live_gate_cycle(cycle, |line| written.push(line.to_string())).is_some());
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(
            !written[0].contains("whitelist") && !written[0].contains("blacklist"),
            "{written:?}"
        );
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
