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
            // A check that cannot certify is a host condition, logged when
            // it is news (`RefusalLog`), on the log the action collects.
            for line in &cycle.log {
                warn!("{}", line);
            }
            if let Some(violations) = cycle.violations.filter(|violations| !violations.is_empty()) {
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
    vulnerability_findings: u64,
    vulnerability_label: String,
    /// Why the whitelist check certifies nothing this cycle: a whitelist is
    /// active and the capture that evaluates it is not running.
    whitelist_refusal: Option<String>,
    /// Why the blacklist check certifies nothing this cycle: the capture is
    /// not running and the daemon holds no blacklisted session.
    blacklist_refusal: Option<String>,
    /// Why the attack pattern detector's count certifies nothing this cycle
    /// (off, stalled, withheld past its budget, unreadable).
    detector_refusal: Option<String>,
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
}

/// The checks the live gate was started with.
#[derive(Debug, Clone, Copy)]
struct LiveGateChecks {
    whitelist: bool,
    blacklist: bool,
    findings: bool,
    include_local_traffic: bool,
}

/// A check of the live gate, as its log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LiveCheck {
    /// The cycle itself: the daemon did not answer one of its reads.
    Cycle,
    Whitelist,
    Blacklist,
    AttackPatterns,
}

impl LiveCheck {
    const ALL: [LiveCheck; 4] = [
        LiveCheck::Cycle,
        LiveCheck::Whitelist,
        LiveCheck::Blacklist,
        LiveCheck::AttackPatterns,
    ];

    fn label(self) -> &'static str {
        match self {
            LiveCheck::Cycle => "the policy check",
            LiveCheck::Whitelist => "the whitelist check",
            LiveCheck::Blacklist => "the blacklist check",
            LiveCheck::AttackPatterns => "the attack pattern check",
        }
    }
}

/// What each live-gate check could not certify, logged as news: when a
/// refusal starts, when its reason changes, and once when it ends; never
/// every cycle. A reason that differs only in its numbers (a wait that
/// grows) is the same reason.
#[derive(Default)]
struct RefusalLog {
    current: std::collections::BTreeMap<LiveCheck, String>,
}

impl RefusalLog {
    /// The lines this cycle's refusals are news for. `evaluated` are the
    /// checks the cycle ran: a cycle the daemon did not answer ran only
    /// itself, and the other checks keep the state they had.
    fn note(&mut self, evaluated: &[LiveCheck], refusals: &[(LiveCheck, String)]) -> Vec<String> {
        let mut lines = Vec::new();
        for &check in evaluated {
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

/// A reason with each run of digits read as one `#`: "withheld for 130s"
/// and "withheld for 140s" are the same refusal.
fn reason_shape(reason: &str) -> String {
    let mut shape = String::with_capacity(reason.len());
    let mut in_number = false;
    for c in reason.chars() {
        if c.is_ascii_digit() {
            if !in_number {
                shape.push('#');
            }
            in_number = true;
        } else {
            shape.push(c);
            in_number = false;
        }
    }
    shape
}

/// One live-gate check: the violations to act on (`None` when the daemon
/// did not answer one of the reads) and the lines to log (`RefusalLog`).
struct LiveGateCycle {
    violations: Option<PolicyViolations>,
    log: Vec<String>,
}

fn live_gate_cycle(
    reads: &impl LiveSessionReads,
    findings: impl FnOnce() -> Result<(u64, String), String>,
    checks: &LiveGateChecks,
    refusal_log: &mut RefusalLog,
) -> LiveGateCycle {
    match collect_policy_violations(reads, findings, checks) {
        Ok(violations) => {
            let log = refusal_log.note(&LiveCheck::ALL, &violations.refusals());
            LiveGateCycle {
                violations: Some(violations),
                log,
            }
        }
        Err(error) => {
            let log = refusal_log.note(&[LiveCheck::Cycle], &[(LiveCheck::Cycle, error)]);
            LiveGateCycle {
                violations: None,
                log,
            }
        }
    }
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
        .map_err(|e| format!("Error getting the capture state: {}", e))
    }

    fn whitelist_name(&self) -> Result<String, String> {
        rpc_get_whitelist_name(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| format!("Error getting the active whitelist: {}", e))
    }

    fn whitelist_conformance(&self) -> Result<bool, String> {
        rpc_get_whitelist_conformance(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| format!("Error getting whitelist conformance: {}", e))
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
        .map_err(|e| format!("Error retrieving LAN sessions: {}", e))
    }

    fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        rpc_get_blacklisted_sessions(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| format!("Error retrieving blacklisted sessions: {}", e))
    }
}

/// The live gate's session checks: the sessions that break the active
/// whitelist or reach a blacklisted destination, and why a check
/// certifies nothing this cycle.
#[derive(Debug, Default)]
struct SessionChecks {
    sessions: Vec<SessionInfoAPI>,
    whitelist_refusal: Option<String>,
    blacklist_refusal: Option<String>,
}

/// Fails closed, as `get-sessions` does. The blacklisted sessions are read
/// whatever the capture: the daemon keeps those it saw when the capture
/// stops, and a session it holds is a violation; only "none" needs a
/// running capture. The whitelist check refuses without a capture
/// (`whitelist_gate`): the daemon serves no whitelist state then. A daemon
/// that does not answer a read is an error for the cycle.
fn collect_session_violations(
    reads: &impl LiveSessionReads,
    fail_on_whitelist: bool,
    fail_on_blacklist: bool,
    include_local_traffic: bool,
) -> Result<SessionChecks, String> {
    let mut checks = SessionChecks::default();
    if !fail_on_whitelist && !fail_on_blacklist {
        return Ok(checks);
    }
    let capturing = reads.is_capturing()?;

    if fail_on_whitelist {
        let active_whitelist = reads.whitelist_name()?;
        match crate::background::whitelist_gate(&active_whitelist, capturing) {
            crate::background::WhitelistGate::NothingToCheck => {}
            crate::background::WhitelistGate::CannotCertify(reason) => {
                checks.whitelist_refusal = Some(reason)
            }
            crate::background::WhitelistGate::Check => {
                if !reads.whitelist_conformance()? {
                    let mut sessions = reads.lan_sessions()?;

                    if !include_local_traffic {
                        sessions = filter_global_sessions(sessions);
                    }

                    let non_conforming: Vec<SessionInfoAPI> = sessions
                        .into_iter()
                        .filter(|session| session.is_whitelisted != WhiteListStateAPI::Conforming)
                        .collect();

                    checks.sessions.extend(non_conforming);
                }
            }
        }
    }

    if fail_on_blacklist {
        let mut blacklisted = reads.blacklisted_sessions()?;
        if !include_local_traffic {
            blacklisted = filter_global_sessions(blacklisted);
        }
        if !blacklisted.is_empty() {
            checks.sessions.extend(blacklisted);
        } else if !capturing {
            checks.blacklist_refusal = Some(crate::background::capture_off_refusal("blacklisted"));
        }
    }

    Ok(checks)
}

fn collect_policy_violations(
    reads: &impl LiveSessionReads,
    findings: impl FnOnce() -> Result<(u64, String), String>,
    checks: &LiveGateChecks,
) -> Result<PolicyViolations, String> {
    let sessions = collect_session_violations(
        reads,
        checks.whitelist,
        checks.blacklist,
        checks.include_local_traffic,
    )?;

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

    Ok(PolicyViolations {
        sessions: sessions.sessions,
        vulnerability_findings,
        vulnerability_label,
        whitelist_refusal: sessions.whitelist_refusal,
        blacklist_refusal: sessions.blacklist_refusal,
        detector_refusal,
    })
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
    /// answers an error, so making it fails the cycle and the test.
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

    /// With the capture off the whitelist check refuses without reading:
    /// the daemon serves no whitelist state then. A failed read fails the
    /// cycle, a clean answer passes, a non-conforming session is a
    /// violation.
    #[test]
    fn live_whitelist_check_fails_closed() {
        let checks = collect_session_violations(&capture_off(), true, false, true).unwrap();
        assert!(checks.sessions.is_empty());
        let refusal = checks.whitelist_refusal.expect("capture off: a refusal");
        assert!(
            refusal.contains("capture is not running") && refusal.contains("custom_whitelist"),
            "{refusal}"
        );
        assert_eq!(checks.blacklist_refusal, None);

        // No whitelist active: nothing to check, capture or not.
        let mut none_active = capture_off();
        none_active.whitelist = Ok(String::new());
        let checks = collect_session_violations(&none_active, true, false, true).unwrap();
        assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());

        // Every read that fails fails the cycle, never read as clean or as
        // "nothing to check".
        let mut no_state = capturing_clean();
        no_state.capturing = failed();
        assert!(collect_session_violations(&no_state, true, false, true).is_err());
        let mut no_name = capturing_clean();
        no_name.whitelist = failed();
        assert!(collect_session_violations(&no_name, true, false, true).is_err());
        let mut no_conformance = capturing_clean();
        no_conformance.conformance = failed();
        assert!(collect_session_violations(&no_conformance, true, false, true).is_err());
        let mut no_list = capturing_clean();
        no_list.conformance = Ok(false);
        no_list.lan = failed();
        assert!(collect_session_violations(&no_list, true, false, true).is_err());

        // Clean.
        let checks = collect_session_violations(&capturing_clean(), true, false, true).unwrap();
        assert!(checks.sessions.is_empty() && checks.whitelist_refusal.is_none());

        // Violation: the non-conforming session is listed.
        let mut violation = capturing_clean();
        violation.conformance = Ok(false);
        violation.lan = Ok(vec![
            session("conforming", WhitelistState::Conforming),
            session("outside", WhitelistState::NonConforming),
        ]);
        let checks = collect_session_violations(&violation, true, false, true).unwrap();
        assert!(checks.whitelist_refusal.is_none());
        assert_eq!(checks.sessions.len(), 1);
        assert_eq!(checks.sessions[0].uid, "outside");
    }

    /// The blacklist check reads the daemon's list whatever the capture: a
    /// blacklisted session the daemon still holds after the capture stopped
    /// is a violation; only "none" with the capture off is a refusal.
    #[test]
    fn live_blacklist_check_reads_what_the_daemon_holds() {
        let checks = collect_session_violations(&capture_off(), false, true, true).unwrap();
        assert!(checks.sessions.is_empty());
        let refusal = checks
            .blacklist_refusal
            .expect("capture off, none held: a refusal");
        assert!(
            refusal.contains("capture is not running") && refusal.contains("blacklisted"),
            "{refusal}"
        );

        let mut held = capture_off();
        held.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
        let checks = collect_session_violations(&held, false, true, true).unwrap();
        assert_eq!(checks.blacklist_refusal, None);
        assert_eq!(checks.sessions.len(), 1);
        assert_eq!(checks.sessions[0].uid, "held");

        let mut no_list = capturing_clean();
        no_list.blacklisted = failed();
        assert!(collect_session_violations(&no_list, false, true, true).is_err());
        let mut no_list_off = capture_off();
        no_list_off.blacklisted = failed();
        assert!(collect_session_violations(&no_list_off, false, true, true).is_err());

        let checks = collect_session_violations(&capturing_clean(), false, true, true).unwrap();
        assert!(checks.sessions.is_empty() && checks.blacklist_refusal.is_none());

        let mut violation = capturing_clean();
        violation.blacklisted = Ok(vec![session("blacklisted", WhitelistState::Unknown)]);
        let checks = collect_session_violations(&violation, false, true, true).unwrap();
        assert!(checks.blacklist_refusal.is_none());
        assert_eq!(checks.sessions.len(), 1);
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
        let checks = collect_session_violations(&unread, false, false, true).unwrap();
        assert!(checks.sessions.is_empty());
        assert!(checks.whitelist_refusal.is_none() && checks.blacklist_refusal.is_none());
    }

    const EVERY_CHECK: LiveGateChecks = LiveGateChecks {
        whitelist: true,
        blacklist: true,
        findings: true,
        include_local_traffic: true,
    };

    fn detector_off() -> Result<(u64, String), String> {
        Err("Attack pattern detector is not running".to_string())
    }

    /// Cycles of the live gate with the daemon's reads faked: a held
    /// blacklisted session cancels with the capture off; each check that
    /// cannot certify is logged when it starts, when its reason changes and
    /// once when it ends, and never makes the cycle cancel by itself.
    #[test]
    fn live_gate_cycles_log_refusals_as_news_and_cancel_on_held_sessions() {
        let mut log = RefusalLog::default();

        // Capture off, nothing held, detector off: three refusals, no cancel.
        let cycle = live_gate_cycle(&capture_off(), detector_off, &EVERY_CHECK, &mut log);
        let violations = cycle.violations.expect("the daemon answered");
        assert!(violations.is_empty(), "a refusal cancels nothing");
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
        let cycle = live_gate_cycle(&capture_off(), detector_off, &EVERY_CHECK, &mut log);
        assert!(cycle.log.is_empty(), "{:?}", cycle.log);

        // The daemon does not answer: the cycle's own refusal, no cancel,
        // and the other checks keep their state.
        let mut down = capture_off();
        down.capturing = failed();
        let cycle = live_gate_cycle(&down, detector_off, &EVERY_CHECK, &mut log);
        assert!(cycle.violations.is_none());
        assert_eq!(cycle.log.len(), 1, "{:?}", cycle.log);
        assert!(
            cycle.log[0].contains("policy check certifies nothing"),
            "{:?}",
            cycle.log
        );
        assert!(
            cycle.log[0].contains("connection refused"),
            "{:?}",
            cycle.log
        );

        // Back, and a blacklisted session held with the capture off: the
        // cycle cancels; the cycle and the blacklist check certify again.
        let mut held = capture_off();
        held.blacklisted = Ok(vec![session("held", WhitelistState::Unknown)]);
        let cycle = live_gate_cycle(&held, detector_off, &EVERY_CHECK, &mut log);
        let violations = cycle.violations.expect("the daemon answered");
        assert!(!violations.is_empty(), "a held blacklisted session cancels");
        assert_eq!(violations.sessions[0].uid, "held");
        assert_eq!(cycle.log.len(), 2, "{:?}", cycle.log);
        assert!(cycle
            .log
            .iter()
            .any(|line| line.contains("policy check certifies again")));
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
        );
        assert!(cycle.violations.expect("answered").is_empty());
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
        };
        let cycle = live_gate_cycle(
            &capturing_clean(),
            || -> Result<(u64, String), String> { panic!("findings not asked for") },
            &only_blacklist,
            &mut RefusalLog::default(),
        );
        assert!(cycle.violations.expect("answered").is_empty() && cycle.log.is_empty());
    }

    /// The news rule: start, change, end, once each; a reason whose numbers
    /// alone moved is the same reason.
    #[test]
    fn refusal_log_logs_news_only() {
        let mut log = RefusalLog::default();
        let all = &LiveCheck::ALL;
        let withheld = |secs: u32| {
            vec![(
                LiveCheck::AttackPatterns,
                format!("adjudication withheld for {secs}s"),
            )]
        };
        assert_eq!(log.note(all, &withheld(130)).len(), 1);
        assert!(
            log.note(all, &withheld(140)).is_empty(),
            "only the number moved"
        );
        assert!(log.note(all, &withheld(1400)).is_empty(), "a longer number");
        let changed = log.note(
            all,
            &[(LiveCheck::AttackPatterns, "the detector is off".to_string())],
        );
        assert_eq!(changed.len(), 1);
        assert!(changed[0].contains("still certifies nothing, now: the detector is off"));
        let ended = log.note(all, &[]);
        assert_eq!(
            ended,
            vec!["Live gate: the attack pattern check certifies again"]
        );
        assert!(log.note(all, &[]).is_empty(), "the end is logged once");
        assert_eq!(reason_shape("for 130s, at 12:05"), "for #s, at #:#");
    }
}
