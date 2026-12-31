//! The agent kill switch, as the daemon carries it: the two start flags, the
//! status command, the `Kill switch:` lines of the daemon's log and the relay
//! of the core's kill switch notifications to the notification channels.
//!
//! The switch itself is the core's: it decides, stops and records. Here the
//! operator's two modes are handed to it at start, its status is read, and
//! what changed is said, in the live gate's words (violation, certifies
//! nothing) and with counts and names only: never a command line, a path or
//! an account.
//!
//! How it differs from the live gate (`--cancel-on-violation`): the gate
//! cancels the pipeline; the kill switch stops the agent's own processes and
//! the job goes on. The two can be combined.

use clap::{Arg, ArgMatches};
use edamame_core::api::api_agentic::{
    agentic_get_kill_switch_status, agentic_get_llm_config, agentic_set_kill_switch,
    get_agentic_notification_history, rpc_agentic_get_kill_switch_status, AgentKillSwitchStatusAPI,
    AgentStopAPI, BlockCauseAPI, BlockedAgentAPI,
};
use edamame_core::core_notifications::{
    channels_from_config, send_notification, NotificationChannel, NotificationMessage,
    NotificationSeverity,
};
use edamame_core::core_system_notifications::{
    KIND_KILL_SWITCH_DEGRADED, KIND_KILL_SWITCH_NOTICE, KIND_KILL_SWITCH_QUARANTINED,
    KIND_KILL_SWITCH_QUARANTINE_LIFTED, KIND_KILL_SWITCH_QUARANTINE_RESTORED,
    KIND_KILL_SWITCH_STOPPED, KIND_KILL_SWITCH_SWITCHED_OFF, KIND_KILL_SWITCH_WOULD_STOP,
};
use edamame_foundation::process_control::{
    release_every_quarantine, AgentQuarantineReport, AGENT_QUARANTINE_UNSUPPORTED, QUARANTINE_AWAY,
    QUARANTINE_MACOS_REFUSES, QUARANTINE_MISSING, QUARANTINE_OPEN,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// The positions of the policy trigger.
pub const POLICY_MODES: [&str; 4] = ["off", "warn", "enforce", "quarantine"];
/// The positions of the attack trigger. No quarantine there: an attack stop
/// ends with the run, so nothing would say when a quarantine is over.
pub const ATTACK_MODES: [&str; 3] = ["off", "warn", "enforce"];

/// The clap ids of the two start flags, also the keys of the service
/// configuration file.
pub const POLICY_KEY: &str = "agent_kill_switch_policy";
pub const ATTACKS_KEY: &str = "agent_kill_switch_attacks";

/// The command that removes every quarantine, run by the package scripts.
pub const RELEASE_ALL_COMMAND: &str = "agent-quarantine-release-all";

/// What the release says when no lock is found anywhere.
const NOTHING_QUARANTINED: &str = "Agent quarantine: no program is quarantined";

/// How a start hands the two modes to the daemon it starts: the launcher
/// and the native service set them, the daemon reads them once and removes
/// them (`StartRequest::take_from_env`). Not a setting to export by hand:
/// the start commands overwrite them from their flags.
const POLICY_ENV: &str = "EDAMAME_AGENT_KILL_SWITCH_POLICY";
const ATTACKS_ENV: &str = "EDAMAME_AGENT_KILL_SWITCH_ATTACKS";

/// How often the daemon reads the switch's status for its log.
const WATCH_INTERVAL: Duration = Duration::from_secs(5);
/// How many of the core's notifications one read looks at.
const NOTIFICATIONS_READ: usize = 100;
/// A channel gets at most this many notifications of one kind in
/// [`RELAY_WINDOW`]. The core tells of a change of the setting each time a
/// different one is made, so a program that turns the switch up and down in
/// a loop raises a notification every few seconds: sent on as they come,
/// they would bury the others in the channel. What is held back is told
/// once, and the daemon's log and the status still hold all of it.
const RELAY_MAX_PER_KIND: usize = 12;
const RELAY_WINDOW: Duration = Duration::from_secs(600);

const POLICY_HELP: &str = "Agent kill switch, AI policy trigger: off, warn, enforce or quarantine. enforce stops an AI agent's own processes when the organization's AI policy fails on this device because of that agent (after a notice, and again each time the agent starts); warn only reports what would be stopped. With enforce an agent is stopped a few seconds after it starts, not prevented from starting; quarantine does what enforce does and also makes the agent's own programs non-runnable until the policy passes again or the agent is allowed, on the platforms where this was measured for that agent (elsewhere it acts as enforce, and the status says so). Unlike --cancel-on-violation, which cancels the pipeline, this stops the agent and the job goes on; the two can be combined. Without this flag the stored setting is left as it is (off on a new install)";
const ATTACKS_HELP: &str = "Agent kill switch, attack trigger: off, warn or enforce. enforce stops the AI agent a confirmed Critical attack pattern finding is attributed to, at once, or after a notice when stopping it closes the application it runs in (that run only: the agent may be started again); warn only reports it. Needs the attack pattern detector to run. Without this flag the stored setting is left as it is (off on a new install)";

/// The two flags of every start command.
pub fn start_args() -> Vec<Arg> {
    vec![
        Arg::new(POLICY_KEY)
            .long("agent-kill-switch-policy")
            .value_name("MODE")
            .help(POLICY_HELP)
            .value_parser(POLICY_MODES),
        Arg::new(ATTACKS_KEY)
            .long("agent-kill-switch-attacks")
            .value_name("MODE")
            .help(ATTACKS_HELP)
            .value_parser(ATTACK_MODES),
    ]
}

/// The positions the trigger of a configuration key takes.
pub fn modes_of(key: &str) -> &'static [&'static str] {
    if key == POLICY_KEY {
        &POLICY_MODES
    } else {
        &ATTACK_MODES
    }
}

/// A mode as the service configuration file gives it: empty is "not set",
/// letter case and surrounding blanks do not count.
pub fn mode_from_conf(key: &str, value: &str) -> Result<Option<String>, String> {
    let mode = value.trim().to_lowercase();
    if mode.is_empty() {
        return Ok(None);
    }
    let modes = modes_of(key);
    if modes.contains(&mode.as_str()) {
        Ok(Some(mode))
    } else {
        Err(format!(
            "{} '{}' is not one of {}",
            key,
            value.trim(),
            modes.join(", ")
        ))
    }
}

/// What a start asks of the switch. `None`: the flag was not given, and the
/// stored mode of that trigger stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartRequest {
    pub policy: Option<String>,
    pub attacks: Option<String>,
}

impl StartRequest {
    /// The two flags of a start command.
    pub fn from_matches(matches: &ArgMatches) -> Self {
        Self {
            policy: matches.get_one::<String>(POLICY_KEY).cloned(),
            attacks: matches.get_one::<String>(ATTACKS_KEY).cloned(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.policy.is_none() && self.attacks.is_none()
    }

    /// Hand the request to the daemon this process starts, or becomes: set
    /// what was asked and remove the rest, so a daemon never takes a mode
    /// from a variable its caller happened to hold.
    pub fn hand_over(&self) {
        for (name, mode) in [(POLICY_ENV, &self.policy), (ATTACKS_ENV, &self.attacks)] {
            match mode {
                Some(mode) => std::env::set_var(name, mode),
                None => std::env::remove_var(name),
            }
        }
    }

    /// The daemon's side of [`Self::hand_over`]: read once, then gone from
    /// the environment. A value that is not a mode is not a request.
    pub fn take_from_env() -> Self {
        let take = |name: &str, modes: &[&str]| {
            let value = std::env::var(name).ok();
            std::env::remove_var(name);
            value
                .map(|v| v.trim().to_lowercase())
                .filter(|v| modes.contains(&v.as_str()))
        };
        Self {
            policy: take(POLICY_ENV, &POLICY_MODES),
            attacks: take(ATTACKS_ENV, &ATTACK_MODES),
        }
    }

    /// The two modes to send to the core's setter, which takes both: a
    /// trigger without a flag keeps its stored mode. `None` when no flag
    /// was given: the setter is not called at all.
    pub fn modes_to_set(
        &self,
        stored_policy: &str,
        stored_attacks: &str,
    ) -> Option<(String, String)> {
        if self.is_empty() {
            return None;
        }
        Some((
            self.policy
                .clone()
                .unwrap_or_else(|| stored_policy.to_string()),
            self.attacks
                .clone()
                .unwrap_or_else(|| stored_attacks.to_string()),
        ))
    }
}

/// Why the core's setter refused (`{"success": false, "error": ...}`),
/// `None` when it did not.
fn setter_refusal(reply: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(reply).ok();
    let success = value
        .as_ref()
        .and_then(|v| v.get("success"))
        .and_then(|s| s.as_bool())
        .unwrap_or(false);
    if success {
        return None;
    }
    Some(
        value
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|e| e.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| "the setting was not answered".to_string()),
    )
}

/// One line of the daemon's log. `warn`: a violation, or a check that
/// certifies nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Line {
    pub warn: bool,
    pub text: String,
}

impl Line {
    fn info(text: String) -> Self {
        Self { warn: false, text }
    }

    fn warn(text: String) -> Self {
        Self { warn: true, text }
    }

    fn log(&self) {
        if self.warn {
            warn!("{}", self.text);
        } else {
            info!("{}", self.text);
        }
    }
}

/// A name the log may carry: an agent, a component or a condition as the
/// policy names it. Anything that could be a path, a command line or free
/// text is left out.
fn plain_name(name: &str) -> Option<&str> {
    let plain = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '+'));
    plain.then_some(name)
}

fn agent_name(agent: &str) -> &str {
    plain_name(agent).unwrap_or("an agent (name withheld)")
}

/// The core's own stable words about a state or a stop (counts, a reason
/// without a value). Anything shaped like a path, an address or an
/// assignment is left out.
fn plain_words(words: &str) -> Option<&str> {
    let plain = !words.is_empty()
        && words.len() <= 200
        && words.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | ',' | '.' | ':' | ';' | '(' | ')' | '-' | '_' | '\''
                )
        });
    plain.then_some(words)
}

fn words_or_withheld(words: &str) -> &str {
    if words.is_empty() {
        "no detail"
    } else {
        plain_words(words).unwrap_or("detail withheld")
    }
}

/// Why the policy names an agent, in the policy's own kinds and names: at
/// most three causes, then how many more.
fn causes_text(causes: &[BlockCauseAPI]) -> String {
    const SHOWN: usize = 3;
    if causes.is_empty() {
        return "no cause given".to_string();
    }
    let mut parts: Vec<String> = causes
        .iter()
        .take(SHOWN)
        .map(|cause| {
            let kind = plain_name(&cause.kind).unwrap_or("component");
            let key = plain_name(&cause.key).unwrap_or("(name withheld)");
            match plain_name(&cause.condition) {
                Some(condition) => format!("{} {} on a host with {}", kind, key, condition),
                None => format!("{} {}", kind, key),
            }
        })
        .collect();
    if causes.len() > SHOWN {
        parts.push(format!("{} more", causes.len() - SHOWN));
    }
    parts.join(", ")
}

fn check_name(trigger: &str) -> &'static str {
    match trigger {
        "attack" => "attack pattern check",
        _ => "AI policy check",
    }
}

/// The modes and whether they are in force, as one line. Logged at start
/// and again whenever it changes.
pub(crate) fn status_line(status: &AgentKillSwitchStatusAPI) -> Line {
    let modes = format!(
        "policy {}, attacks {}",
        words_or_withheld(&status.policy_mode),
        words_or_withheld(&status.attack_mode)
    );
    let by = match (status.managed, status.locked) {
        (true, true) => " (set and locked by the organization)",
        (true, false) => " (set by the organization)",
        _ => "",
    };
    let all_off = status.policy_mode == "off" && status.attack_mode == "off";
    let detail = words_or_withheld(&status.state_detail);
    match status.state.as_str() {
        "ready" => Line::info(format!("Kill switch: in force: {}{}", modes, by)),
        "inactive" if all_off => Line::info(format!("Kill switch: off: {}{}", modes, by)),
        "inactive" => Line::warn(format!(
            "Kill switch: not in force: {}{} are set, but {}. No agent is stopped",
            modes, by, detail
        )),
        "degraded" if about_named_agents_only(&status.state_detail) => Line::warn(format!(
            "Kill switch: in force, but not in full for every agent: {}{} ({})",
            modes, by, detail
        )),
        "degraded" => Line::warn(format!(
            "Kill switch: certifies nothing: {}{} are set, but the running agents cannot be read ({}). No agent is stopped until they can be, and none is reported as not running",
            modes, by, detail
        )),
        // Either trigger: the AI policy check gave no verdict, or nothing
        // can confirm an attack pattern finding (the detail says which).
        "cannot_tell" => Line::warn(format!(
            "Kill switch: certifies nothing: {}{} are set, but a trigger cannot tell ({}). That trigger stops no agent, and makes and lifts no block, until it can",
            modes, by, detail
        )),
        _ => Line::warn(format!(
            "Kill switch: certifies nothing: {}{} are set, and its state is not one this version knows ({})",
            modes, by, detail
        )),
    }
}

/// Whether every reason of a degraded state names the agents it is about (a
/// lock that is not in force, an agent no stop is measured for here): the
/// kill switch acts on every other one, and on an agent whose lock is
/// missing each time it starts.
fn about_named_agents_only(detail: &str) -> bool {
    // As core words them, each followed by the agents.
    const REASONS: [&str; 5] = [
        "quarantine not in force:",
        "quarantine plan not validated on this platform:",
        "no quarantine plan on this platform:",
        "stop plan not validated on this platform:",
        "no stop plan on this platform:",
    ];
    detail
        .split(';')
        .map(str::trim)
        .all(|reason| REASONS.iter().any(|known| reason.starts_with(known)))
}

/// An agent the policy names, in the state it entered.
fn blocked_line(blocked: &BlockedAgentAPI, notice_secs: u32) -> Line {
    let agent = agent_name(&blocked.agent);
    let causes = causes_text(&blocked.causes);
    match blocked.state.as_str() {
        "notice" => Line::warn(format!(
            "Kill switch: violation: {} breaks the AI policy ({}). It is stopped after a notice of {} seconds, and each time it starts until the cause is fixed{}",
            agent,
            causes,
            notice_secs,
            if blocked.closes_host {
                "; stopping it closes the application it runs in"
            } else {
                ""
            }
        )),
        "blocked" => Line::warn(format!(
            "Kill switch: violation: {} is blocked ({}). It is stopped each time it starts until the cause is fixed",
            agent, causes
        )),
        "quarantined" => Line::warn(format!(
            "Kill switch: violation: {} is quarantined ({}). {} program(s) of its own cannot be started until the cause is fixed",
            agent, causes, blocked.quarantine_files
        )),
        "would_block" => Line::warn(format!(
            "Kill switch: violation, warn only: {} breaks the AI policy ({}). It would be stopped; nothing is stopped in warn mode",
            agent, causes
        )),
        _ => Line::warn(format!(
            "Kill switch: violation: {} breaks the AI policy ({})",
            agent, causes
        )),
    }
}

/// The quarantine of a blocked agent when it is not, or not fully, in force:
/// the agent is stopped each time it starts, and it can still be started.
/// `None` when there is nothing to say: no quarantine is asked, it is in
/// force (the agent's own line says it), or its first order is on its way.
fn quarantine_gap_line(blocked: &BlockedAgentAPI) -> Option<Line> {
    let state = match blocked.quarantine.as_str() {
        "" | "applied" => return None,
        "wanted" if blocked.quarantine_detail.is_empty() => return None,
        "wanted" => "is not in force yet",
        "partial" => "is in force for a part of its programs only",
        "failed" => "could not be put in force",
        "not_validated" => "is not in force: it was not measured for this agent on this platform",
        "unsupported" => "does not exist on this platform",
        "cannot_tell" => "cannot be read",
        _ => "is in a state this version does not know",
    };
    let detail = if blocked.quarantine_detail.is_empty() {
        String::new()
    } else {
        format!(" ({})", words_or_withheld(&blocked.quarantine_detail))
    };
    Some(Line::warn(format!(
        "Kill switch: certifies nothing: the quarantine of {} {}{}. The agent is stopped each time it starts",
        agent_name(&blocked.agent),
        state,
        detail
    )))
}

/// An agent the policy names whose extension an open editor holds: it has no
/// process of its own there, and an editor is never closed for it.
fn open_in_editor_line(agent: &str) -> Line {
    Line::warn(format!(
        "Kill switch: certifies nothing: an editor that holds the extension of {0} is open. An editor is never closed for an agent, so {0} is not stopped there",
        agent_name(agent)
    ))
}

/// Agents that may run again and whose programs are still locked.
fn releases_line(pending: u32) -> Line {
    if pending == 0 {
        Line::info("Kill switch: every quarantine that ended is removed".to_string())
    } else {
        Line::warn(format!(
            "Kill switch: certifies nothing: {} agent(s) may run again, and their programs are still quarantined. The removal is tried again until it is done",
            pending
        ))
    }
}

/// An agent the policy no longer names.
fn lifted_line(agent: &str, state_before: &str) -> Line {
    let agent = agent_name(agent);
    if state_before == "would_block" {
        Line::info(format!("Kill switch: {} would no longer be stopped", agent))
    } else {
        Line::info(format!(
            "Kill switch: block lifted: {} may run again",
            agent
        ))
    }
}

/// A stop, or what `warn` would have stopped.
fn stop_line(stop: &AgentStopAPI) -> Line {
    let agent = agent_name(&stop.agent);
    let check = check_name(&stop.trigger);
    let outcome = plain_name(&stop.outcome).unwrap_or("unknown");
    match stop.outcome.as_str() {
        "would_stop" => Line::warn(format!(
            "Kill switch: violation, warn only: {} would be stopped ({}): {} process(es) running, nothing was stopped",
            agent, check, stop.processes
        )),
        "stopped" | "forced" => Line::warn(format!(
            "Kill switch: violation: {} stopped ({}): {} process(es), outcome {}",
            agent, check, stop.processes, outcome
        )),
        "refused" => Line::warn(format!(
            "Kill switch: certifies nothing: {} could not be stopped ({}): {} process(es), outcome refused ({}). A daemon that does not run as root or as an administrator cannot stop another account's processes",
            agent,
            check,
            stop.processes,
            words_or_withheld(&stop.detail)
        )),
        _ => Line::warn(format!(
            "Kill switch: certifies nothing: {} could not be stopped in full ({}): {} process(es), outcome {} ({})",
            agent,
            check,
            stop.processes,
            outcome,
            words_or_withheld(&stop.detail)
        )),
    }
}

fn stop_id(stop: &AgentStopAPI) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        stop.at, stop.agent, stop.trigger, stop.outcome, stop.finding_id
    )
}

/// The kinds of the core's notifications that tell of the switch.
const NOTIFICATION_KINDS: [&str; 8] = [
    KIND_KILL_SWITCH_NOTICE,
    KIND_KILL_SWITCH_STOPPED,
    KIND_KILL_SWITCH_WOULD_STOP,
    KIND_KILL_SWITCH_DEGRADED,
    KIND_KILL_SWITCH_SWITCHED_OFF,
    KIND_KILL_SWITCH_QUARANTINED,
    KIND_KILL_SWITCH_QUARANTINE_RESTORED,
    KIND_KILL_SWITCH_QUARANTINE_LIFTED,
];

/// A notification of the core to pass on as the core wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Relayed {
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    /// The values the core put in the text (the agent, the trigger, the
    /// seconds of a notice), by name.
    pub arguments: BTreeMap<String, String>,
}

/// The notifications of the switch in the core's history, oldest first,
/// with their ids.
fn switch_notifications(history: &serde_json::Value) -> Vec<(String, Relayed)> {
    let text = |entry: &serde_json::Value, field: &str| {
        entry
            .get(field)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    history
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    let kind = text(entry, "source");
                    let id = text(entry, "notification_id");
                    if id.is_empty() || !NOTIFICATION_KINDS.contains(&kind.as_str()) {
                        return None;
                    }
                    Some((
                        id,
                        Relayed {
                            kind,
                            severity: text(entry, "severity"),
                            title: text(entry, "title"),
                            body: text(entry, "body"),
                            arguments: entry
                                .get("arguments")
                                .and_then(|v| v.as_object())
                                .map(|arguments| {
                                    arguments
                                        .iter()
                                        .filter_map(|(name, value)| {
                                            Some((name.clone(), value.as_str()?.to_string()))
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A notice of the attack trigger: when stopping the agent closes the
/// application it runs in, the stop waits for a notice first. The status
/// does not hold that wait (its list is the policy's), so the line is made
/// from the core's notification: the agent, the check and the seconds.
pub(crate) fn attack_notice_line(notification: &Relayed) -> Option<Line> {
    let argument = |name: &str| {
        notification
            .arguments
            .get(name)
            .map(String::as_str)
            .unwrap_or_default()
    };
    if notification.kind != KIND_KILL_SWITCH_NOTICE || argument("trigger") != "attack" {
        return None;
    }
    let seconds = argument("notice_secs");
    let seconds =
        if !seconds.is_empty() && seconds.len() <= 6 && seconds.chars().all(|c| c.is_ascii_digit())
        {
            seconds
        } else {
            "some"
        };
    Some(Line::warn(format!(
        "Kill switch: violation: a confirmed Critical attack pattern is attributed to {} ({}). It is stopped after a notice of {} seconds; stopping it closes the application it runs in",
        agent_name(argument("agent")),
        plain_name(argument("reason")).unwrap_or("check name withheld"),
        seconds
    )))
}

/// What the daemon already said of the switch: its log tells news only.
#[derive(Debug, Default)]
pub(crate) struct KillSwitchWatch {
    status: Option<String>,
    /// Each agent the policy names, with its state.
    blocked: BTreeMap<String, String>,
    /// What was last said of each agent's quarantine that is not in force.
    quarantine_gaps: BTreeMap<String, String>,
    /// The agents an open editor holds.
    open_in_editor: BTreeSet<String>,
    /// Times each agent's quarantine was undone and applied again.
    restored: BTreeMap<String, u32>,
    /// Quarantines that ended and are not removed yet.
    releases_pending: u32,
    stops: BTreeSet<String>,
    notifications: BTreeSet<String>,
    relay: RelayBudget,
}

/// What to do with a notification that is news for the channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relay {
    Send,
    /// Over the limit of its kind: not sent, and the channels are told that
    /// more of this kind are held back.
    HoldBackAndSay,
    /// Over the limit, and the channels were already told.
    HoldBack,
}

/// How many notifications of each kind went to the channels lately
/// ([`RELAY_MAX_PER_KIND`] in [`RELAY_WINDOW`]). Each kind has its own
/// count: a flood of one kind never holds back another.
#[derive(Debug, Default)]
pub(crate) struct RelayBudget {
    /// When the last notifications of a kind were sent, oldest first.
    sent: BTreeMap<String, VecDeque<Instant>>,
    /// When the channels were last told that a kind is held back.
    told: BTreeMap<String, Instant>,
}

impl RelayBudget {
    pub(crate) fn decide(&mut self, kind: &str, now: Instant) -> Relay {
        let sent = self.sent.entry(kind.to_string()).or_default();
        while sent
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= RELAY_WINDOW)
        {
            sent.pop_front();
        }
        if sent.len() < RELAY_MAX_PER_KIND {
            sent.push_back(now);
            return Relay::Send;
        }
        let told_lately = self
            .told
            .get(kind)
            .is_some_and(|at| now.saturating_duration_since(*at) < RELAY_WINDOW);
        if told_lately {
            Relay::HoldBack
        } else {
            self.told.insert(kind.to_string(), now);
            Relay::HoldBackAndSay
        }
    }
}

impl KillSwitchWatch {
    /// A watch that tells nothing of what happened before this daemon: the
    /// stops and the notifications already recorded are known to it. The
    /// modes and the agents the policy names now are news to it, so a start
    /// says them.
    pub(crate) fn starting_from(
        status: &AgentKillSwitchStatusAPI,
        history: &serde_json::Value,
    ) -> Self {
        Self {
            status: None,
            blocked: BTreeMap::new(),
            quarantine_gaps: BTreeMap::new(),
            open_in_editor: BTreeSet::new(),
            restored: status
                .blocked
                .iter()
                .map(|blocked| (blocked.agent.clone(), blocked.quarantine_restored))
                .collect(),
            releases_pending: 0,
            stops: status.recent_stops.iter().map(stop_id).collect(),
            notifications: switch_notifications(history)
                .into_iter()
                .map(|(id, _)| id)
                .collect(),
            relay: RelayBudget::default(),
        }
    }

    /// The lines this reading of the status is news for.
    pub(crate) fn note(&mut self, status: &AgentKillSwitchStatusAPI) -> Vec<Line> {
        let mut lines = Vec::new();

        let now = status_line(status);
        if self.status.as_deref() != Some(now.text.as_str()) {
            self.status = Some(now.text.clone());
            lines.push(now);
        }

        let mut named = BTreeMap::new();
        let mut gaps = BTreeMap::new();
        let mut open_in_editor = BTreeSet::new();
        let mut restored = BTreeMap::new();
        for blocked in &status.blocked {
            if self.blocked.get(&blocked.agent) != Some(&blocked.state) {
                lines.push(blocked_line(blocked, status.notice_secs));
            }
            named.insert(blocked.agent.clone(), blocked.state.clone());

            let times = blocked.quarantine_restored;
            if times > self.restored.get(&blocked.agent).copied().unwrap_or(0) {
                lines.push(Line::warn(format!(
                    "Kill switch: violation: the quarantine of {} was undone outside EDAMAME and is applied again ({} time(s) so far)",
                    agent_name(&blocked.agent),
                    times
                )));
            }
            restored.insert(blocked.agent.clone(), times);

            if let Some(gap) = quarantine_gap_line(blocked) {
                if self.quarantine_gaps.get(&blocked.agent) != Some(&gap.text) {
                    lines.push(gap.clone());
                }
                gaps.insert(blocked.agent.clone(), gap.text);
            }
            if blocked.open_in_editor {
                if !self.open_in_editor.contains(&blocked.agent) {
                    lines.push(open_in_editor_line(&blocked.agent));
                }
                open_in_editor.insert(blocked.agent.clone());
            }
        }
        self.quarantine_gaps = gaps;
        self.open_in_editor = open_in_editor;
        self.restored = restored;
        for (agent, state_before) in &self.blocked {
            if !named.contains_key(agent) {
                lines.push(lifted_line(agent, state_before));
            }
        }
        self.blocked = named;

        if status.quarantine_releases_pending != self.releases_pending {
            self.releases_pending = status.quarantine_releases_pending;
            lines.push(releases_line(self.releases_pending));
        }

        // Newest first in the status: said oldest first.
        let mut recorded = BTreeSet::new();
        for stop in status.recent_stops.iter().rev() {
            let id = stop_id(stop);
            if !self.stops.contains(&id) {
                lines.push(stop_line(stop));
            }
            recorded.insert(id);
        }
        self.stops = recorded;

        lines
    }

    /// The notifications of the switch this reading of the core's history
    /// is news for, oldest first.
    pub(crate) fn new_notifications(&mut self, history: &serde_json::Value) -> Vec<Relayed> {
        let mut news = Vec::new();
        let mut recorded = BTreeSet::new();
        for (id, notification) in switch_notifications(history) {
            if !self.notifications.contains(&id) {
                news.push(notification);
            }
            recorded.insert(id);
        }
        // A history that could not be read tells nothing: what was known
        // stays known.
        if history.is_array() {
            self.notifications = recorded;
        }
        news
    }
}

fn notification_history() -> serde_json::Value {
    serde_json::from_str(&get_agentic_notification_history(NOTIFICATIONS_READ))
        .unwrap_or(serde_json::Value::Null)
}

/// The channels the daemon's alerts already go to: the Slack escalations
/// channel (the actions channel when there is none) and Telegram, as the
/// AI configuration holds them.
fn relay_channels() -> Vec<NotificationChannel> {
    let config = agentic_get_llm_config();
    let slack_channel = if config.slack_escalations_channel.is_empty() {
        &config.slack_actions_channel
    } else {
        &config.slack_escalations_channel
    };
    channels_from_config(
        if config.slack_enabled {
            &config.slack_bot_token
        } else {
            ""
        },
        slack_channel,
        if config.telegram_enabled {
            &config.telegram_bot_token
        } else {
            ""
        },
        &config.telegram_chat_id,
    )
}

/// The message of a relayed notification: the core's title and body as
/// written, with the device it comes from.
pub(crate) fn relay_message(notification: &Relayed, device: &str) -> NotificationMessage {
    let title = if device.is_empty() {
        notification.title.clone()
    } else {
        format!("{} on {}", notification.title, device)
    };
    let severity = match notification.severity.as_str() {
        "CRITICAL" => NotificationSeverity::Critical,
        _ => NotificationSeverity::Warning,
    };
    NotificationMessage::new(title, notification.body.clone(), severity)
}

/// What the channels are told when the notifications of one kind go over
/// their limit: once per [`RELAY_WINDOW`], in place of the ones held back.
pub(crate) fn held_back_message(kind: &str, device: &str) -> NotificationMessage {
    let title = if device.is_empty() {
        "Agent kill switch: notifications held back".to_string()
    } else {
        format!("Agent kill switch: notifications held back on {}", device)
    };
    NotificationMessage::new(
        title,
        format!(
            "More than {} notifications of the kind {} in {} minutes: more of this kind are not sent here for up to {} minutes. Something changes the agent kill switch, or what it acts on, again and again. Read what it does on the device: edamame_posture agent-kill-switch-status, and the lines of the daemon's log that start with Kill switch.",
            RELAY_MAX_PER_KIND,
            plain_name(kind).unwrap_or("(name withheld)"),
            RELAY_WINDOW.as_secs() / 60,
            RELAY_WINDOW.as_secs() / 60
        ),
        NotificationSeverity::Warning,
    )
}

/// Send the core's new kill switch notifications to the notification
/// channels. The core writes them for its own notification list; a daemon
/// has no screen, so its channels carry them.
fn relay_notifications(watch: &mut KillSwitchWatch, device: &str) {
    let news = watch.new_notifications(&notification_history());
    // Said in the log whether or not a channel is configured.
    for line in news.iter().filter_map(attack_notice_line) {
        line.log();
    }
    if news.is_empty() {
        return;
    }
    let channels = relay_channels();
    if channels.is_empty() {
        return;
    }
    for notification in news {
        let message = match watch.relay.decide(&notification.kind, Instant::now()) {
            Relay::Send => relay_message(&notification, device),
            Relay::HoldBackAndSay => {
                warn!(
                    "Kill switch: notification {} held back: more than {} of its kind in {} minutes. The channels are told once",
                    notification.kind,
                    RELAY_MAX_PER_KIND,
                    RELAY_WINDOW.as_secs() / 60
                );
                held_back_message(&notification.kind, device)
            }
            Relay::HoldBack => {
                warn!(
                    "Kill switch: notification {} held back: more than {} of its kind in {} minutes",
                    notification.kind,
                    RELAY_MAX_PER_KIND,
                    RELAY_WINDOW.as_secs() / 60
                );
                continue;
            }
        };
        let results = edamame_foundation::runtime::block_on(async {
            send_notification(&channels, &message).await
        });
        for (channel, sent) in results {
            if sent {
                info!(
                    "Kill switch: notification {} sent via {}",
                    notification.kind, channel
                );
            } else {
                warn!(
                    "Kill switch: notification {} could not be sent via {}",
                    notification.kind, channel
                );
            }
        }
    }
}

/// The reason of a refusal for the log: the core's own words when they are
/// plain, else only whether the organization holds the modes.
fn refusal_words(reason: &str) -> &str {
    match plain_words(reason) {
        Some(words) => words,
        None if reason.starts_with("managed:") => {
            "managed: the modes are set and locked by the organization"
        }
        None => "detail withheld",
    }
}

/// Hand the start's request to the core's setter (`set`), which takes both
/// modes: `stored` reads the two modes as set, for the trigger without a
/// flag. Without any flag nothing is read and nothing is set. A refusal (a
/// mode the organization sets and locks) is not an error of the start: the
/// line says it and the status shows who holds the modes.
pub(crate) fn apply_start_request_with(
    request: &StartRequest,
    stored: impl FnOnce() -> Option<(String, String)>,
    set: impl FnOnce(String, String) -> String,
) -> Line {
    if request.is_empty() {
        return Line::info(
            "Kill switch: no mode given at start, the stored setting is left as it is".to_string(),
        );
    }
    let (policy, attacks) = match (&request.policy, &request.attacks) {
        // Both flags: nothing stored is needed.
        (Some(policy), Some(attacks)) => (policy.clone(), attacks.clone()),
        _ => match stored() {
            Some((stored_policy, stored_attacks)) => request
                .modes_to_set(&stored_policy, &stored_attacks)
                .unwrap_or((stored_policy, stored_attacks)),
            // Sending a guess for the other trigger would overwrite its
            // stored mode.
            None => {
                return Line::warn(
                    "Kill switch: the mode given at start was not applied: the stored setting could not be read, and the mode of the other trigger is sent with it. Give both flags, or start the daemon again".to_string(),
                );
            }
        },
    };
    match setter_refusal(&set(policy.clone(), attacks.clone())) {
        None => Line::info(format!(
            "Kill switch: set at start: policy {}, attacks {}",
            policy, attacks
        )),
        Some(reason) => Line::warn(format!(
            "Kill switch: the modes given at start (policy {}, attacks {}) were refused: {}. The daemon goes on with the modes in force; agent-kill-switch-status shows them",
            policy,
            attacks,
            refusal_words(&reason)
        )),
    }
}

/// The core's word for a setting it has not read from its storage yet.
const SETTING_UNREAD: &str = "the setting is not read yet";

/// The two modes as stored. `None` while the core has not read its setting:
/// the modes it reports then are its defaults, not what is stored.
pub(crate) fn stored_modes(status: &AgentKillSwitchStatusAPI) -> Option<(String, String)> {
    let unread = status.state == "inactive" && status.state_detail == SETTING_UNREAD;
    (!unread).then(|| (status.policy_mode.clone(), status.attack_mode.clone()))
}

fn apply_start_request(request: &StartRequest) {
    apply_start_request_with(
        request,
        || stored_modes(&agentic_get_kill_switch_status()),
        agentic_set_kill_switch,
    )
    .log();
}

/// The daemon's start: apply the request, say the modes in force, then keep
/// saying what changes (a notice, a block, a stop, a check that certifies
/// nothing, a block lifted) and relay the core's notifications. Called once
/// the core is up and protection is decided; never fatal to the start.
pub fn start_in_daemon(request: StartRequest) {
    // Read before anything is set: what this daemon causes is news.
    let mut watch =
        KillSwitchWatch::starting_from(&agentic_get_kill_switch_status(), &notification_history());
    apply_start_request(&request);
    for line in watch.note(&agentic_get_kill_switch_status()) {
        line.log();
    }
    let device = sysinfo::System::host_name().unwrap_or_default();
    let spawned = std::thread::Builder::new()
        .name("kill-switch-watch".to_string())
        .spawn(move || loop {
            std::thread::sleep(WATCH_INTERVAL);
            for line in watch.note(&agentic_get_kill_switch_status()) {
                line.log();
            }
            relay_notifications(&mut watch, &device);
        });
    if let Err(e) = spawned {
        warn!(
            "Kill switch: the daemon's log will not tell of the switch (the watch did not start: {}). agent-kill-switch-status still reads it",
            e
        );
    }
}

/// `agent-kill-switch-status`: the running daemon's status of the switch, as
/// JSON (the shape of the RPC).
pub fn background_agent_kill_switch_status() -> i32 {
    match rpc_agentic_get_kill_switch_status(
        &crate::EDAMAME_CA_PEM,
        &crate::EDAMAME_CLIENT_PEM,
        &crate::EDAMAME_CLIENT_KEY,
        &crate::EDAMAME_TARGET,
    ) {
        Ok(status) => match serde_json::to_string_pretty(&status) {
            Ok(pretty) => {
                println!("{}", pretty);
                0
            }
            Err(e) => {
                eprintln!("Error formatting agent kill switch status JSON: {}", e);
                crate::ERROR_CODE_SERVER_ERROR
            }
        },
        Err(e) => {
            eprintln!("Error getting agent kill switch status: {}", e);
            crate::ERROR_CODE_SERVER_ERROR
        }
    }
}

/// `agent-quarantine-release-all`: remove every lock a quarantine put on a
/// program, whoever holds the record of it. For the removal of the package,
/// and for support. It needs neither a daemon nor the core: what was locked
/// is read from the privileged ledger and from the marks on the files.
pub fn agent_quarantine_release_all() -> i32 {
    let report = release_every_quarantine();
    let (code, lines) = for_this_account(release_all_result(&report), runs_as_administrator());
    for line in lines {
        if line.warn {
            eprintln!("{}", line.text);
        } else {
            println!("{}", line.text);
        }
    }
    code
}

/// Whether this process has the rights to read what the system's service
/// locked: the account it acts as. `get_admin_status` also answers yes to an
/// ordinary account that `sudo -u` switched to, since `SUDO_USER` is set there.
fn runs_as_administrator() -> bool {
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions and cannot fail.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    return edamame_foundation::admin::get_admin_status();
}

/// What a release says when an ordinary account ran it. It sees the locks of
/// a daemon that account runs itself, not those of the system's service: that
/// none was found says nothing of the others, so it is not told as "nothing
/// is quarantined", and the command fails.
fn for_this_account((code, mut lines): (i32, Vec<Line>), privileged: bool) -> (i32, Vec<Line>) {
    if privileged {
        return (code, lines);
    }
    lines.retain(|line| line.text != NOTHING_QUARANTINED);
    lines.push(Line::warn(
        "Agent quarantine: this command ran without administrator rights, so it did not look at what the EDAMAME Posture service locked. Run it as root or as an administrator"
            .to_string(),
    ));
    (code.max(1), lines)
}

/// What still frees an application macOS did not let EDAMAME release.
const BY_HAND_ON_MACOS: &str = "Agent quarantine: give EDAMAME Posture Full Disk Access (System Settings > Privacy & Security) and run this command again. Without EDAMAME: install the application again, or run \"chmod a+x\" on the file named above from a terminal that has Full Disk Access";

/// The exit code and the words of a release of every quarantine. A report
/// that measured nothing is a failure: it never reads as "nothing was
/// locked". The paths are said here, unlike in the daemon's log: the command
/// answers the administrator who ran it.
pub(crate) fn release_all_result(report: &AgentQuarantineReport) -> (i32, Vec<Line>) {
    if !report.measured {
        // A platform without a quarantine never locked anything.
        if report.detail == AGENT_QUARANTINE_UNSUPPORTED {
            return (
                0,
                vec![Line::info(
                    "Agent quarantine: not supported on this platform, nothing to release"
                        .to_string(),
                )],
            );
        }
        return (
            1,
            vec![Line::warn(format!(
                "Agent quarantine: could not tell what is quarantined ({}). Run this command as root or as an administrator",
                report.detail
            ))],
        );
    }
    let mut lines = Vec::new();
    let mut released = 0;
    let mut kept = 0;
    let mut away = 0;
    for file in &report.files {
        // Its folder could not be reached (a home that is not mounted): a
        // lock may be there when it comes back, whatever the state says.
        if file.says(QUARANTINE_AWAY) {
            away += 1;
            lines.push(Line::warn(format!(
                "Agent quarantine: a program of {} could not be reached and is still locked. It was at {} when it was locked. Once its folder is back, run this command again, or unlock the file by hand (README, \"Quarantine\")",
                agent_name(&file.agent),
                file.path
            )));
            continue;
        }
        match file.state.as_str() {
            QUARANTINE_OPEN => released += 1,
            // The program was removed since: nothing is locked there.
            QUARANTINE_MISSING => {}
            _ => {
                kept += 1;
                lines.push(Line::warn(format!(
                    "Agent quarantine: {} was not released: {}{}",
                    file.path,
                    agent_name(&file.agent),
                    if file.detail.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", file.detail)
                    }
                )));
            }
        }
    }
    if report
        .files
        .iter()
        .any(|file| file.says(QUARANTINE_MACOS_REFUSES))
    {
        lines.push(Line::warn(BY_HAND_ON_MACOS.to_string()));
    }
    if released == 0 && kept == 0 && away == 0 {
        lines.push(Line::info(NOTHING_QUARANTINED.to_string()));
    } else {
        lines.push(Line::info(format!(
            "Agent quarantine: {} program(s) released, {} left, {} not reached. A daemon that runs with the quarantine in force quarantines them again within a minute: stop it first, or set its policy trigger to another mode",
            released, kept, away
        )));
    }
    (i32::from(kept + away > 0), lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::build_cli;

    const START_COMMANDS: [&str; 3] = [
        "foreground-start",
        "background-start",
        "background-start-disconnected",
    ];

    fn request_of(args: &[&str]) -> Result<StartRequest, clap::Error> {
        let matches = build_cli().try_get_matches_from(args)?;
        let (_, sub) = matches.subcommand().expect("subcommand");
        Ok(StartRequest::from_matches(sub))
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn every_start_command_takes_each_flag_with_each_mode() {
        for command in START_COMMANDS {
            for mode in POLICY_MODES {
                let policy = request_of(&[
                    "edamame_posture",
                    command,
                    "--agent-kill-switch-policy",
                    mode,
                ])
                .unwrap_or_else(|e| panic!("{command} policy {mode}: {e}"));
                assert_eq!(
                    policy,
                    StartRequest {
                        policy: Some(mode.to_string()),
                        attacks: None
                    },
                    "{command} policy {mode}"
                );
            }
            for mode in ATTACK_MODES {
                let attacks = request_of(&[
                    "edamame_posture",
                    command,
                    "--agent-kill-switch-attacks",
                    mode,
                ])
                .unwrap_or_else(|e| panic!("{command} attacks {mode}: {e}"));
                assert_eq!(
                    attacks,
                    StartRequest {
                        policy: None,
                        attacks: Some(mode.to_string())
                    },
                    "{command} attacks {mode}"
                );
            }
            let both = request_of(&[
                "edamame_posture",
                command,
                "--agent-kill-switch-policy",
                "enforce",
                "--agent-kill-switch-attacks",
                "warn",
                "--cancel-on-violation",
                "--fail-on-findings",
            ])
            .unwrap_or_else(|e| panic!("{command} both: {e}"));
            assert_eq!(
                both,
                StartRequest {
                    policy: Some("enforce".to_string()),
                    attacks: Some("warn".to_string())
                },
                "{command}: both flags, with the live gate's"
            );
        }
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn a_start_without_the_flags_asks_nothing() {
        for command in START_COMMANDS {
            let request = request_of(&["edamame_posture", command]).expect("parses");
            assert!(request.is_empty(), "{command}");
            // No flag: the setter is not called, whatever is stored.
            assert_eq!(request.modes_to_set("enforce", "warn"), None, "{command}");
        }
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn a_wrong_mode_is_refused_at_parse_time_with_the_modes_of_the_flag() {
        for command in START_COMMANDS {
            for (flag, key) in [
                ("--agent-kill-switch-policy", POLICY_KEY),
                ("--agent-kill-switch-attacks", ATTACKS_KEY),
            ] {
                for wrong in ["on", "Enforce", "block", ""] {
                    let error = request_of(&["edamame_posture", command, flag, wrong])
                        .expect_err("a wrong mode is refused");
                    let text = error.to_string();
                    for mode in modes_of(key) {
                        assert!(
                            text.contains(mode),
                            "{command} {flag} '{wrong}': the refusal names {mode}: {text}"
                        );
                    }
                }
                // The flag takes a value.
                assert!(request_of(&["edamame_posture", command, flag]).is_err());
            }
            // An attack stop ends with the run: no quarantine there.
            let error = request_of(&[
                "edamame_posture",
                command,
                "--agent-kill-switch-attacks",
                "quarantine",
            ])
            .expect_err("the attack trigger takes no quarantine")
            .to_string();
            assert!(!error.contains("enforce, quarantine"), "{error}");
        }
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn the_flags_show_in_the_help_of_every_start_command() {
        for command in START_COMMANDS {
            let mut cli = build_cli();
            let sub = cli
                .find_subcommand_mut(command)
                .unwrap_or_else(|| panic!("{command} exists"));
            // The help is wrapped: compare without its line breaks.
            let help = sub
                .render_long_help()
                .to_string()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            for flag in ["--agent-kill-switch-policy", "--agent-kill-switch-attacks"] {
                assert!(help.contains(flag), "{command} help names {flag}");
            }
            assert!(
                help.contains("--cancel-on-violation, which cancels the pipeline"),
                "{command} help says how the switch differs from the live gate"
            );
        }
    }

    #[test]
    fn one_flag_keeps_the_stored_mode_of_the_other_trigger() {
        let policy_only = StartRequest {
            policy: Some("enforce".to_string()),
            attacks: None,
        };
        assert_eq!(
            policy_only.modes_to_set("off", "warn"),
            Some(("enforce".to_string(), "warn".to_string()))
        );
        let attacks_only = StartRequest {
            policy: None,
            attacks: Some("off".to_string()),
        };
        assert_eq!(
            attacks_only.modes_to_set("enforce", "enforce"),
            Some(("enforce".to_string(), "off".to_string()))
        );
        let both = StartRequest {
            policy: Some("warn".to_string()),
            attacks: Some("warn".to_string()),
        };
        assert_eq!(
            both.modes_to_set("enforce", "off"),
            Some(("warn".to_string(), "warn".to_string()))
        );
        // `off` is a request like the others: it is sent.
        let off = StartRequest {
            policy: Some("off".to_string()),
            attacks: None,
        };
        assert_eq!(
            off.modes_to_set("enforce", "enforce"),
            Some(("off".to_string(), "enforce".to_string()))
        );
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn the_request_reaches_the_daemon_once_and_an_unset_flag_clears_a_stale_value() {
        // A caller's own variables are not a request: a start without the
        // flags removes them.
        std::env::set_var(POLICY_ENV, "enforce");
        std::env::set_var(ATTACKS_ENV, "enforce");
        StartRequest::default().hand_over();
        assert!(std::env::var(POLICY_ENV).is_err());
        assert!(std::env::var(ATTACKS_ENV).is_err());
        assert!(StartRequest::take_from_env().is_empty());

        let request = StartRequest {
            policy: Some("warn".to_string()),
            attacks: None,
        };
        request.hand_over();
        assert_eq!(StartRequest::take_from_env(), request);
        // Read once: gone from the environment the daemon's children get.
        assert!(std::env::var(POLICY_ENV).is_err());
        assert!(StartRequest::take_from_env().is_empty());

        // Not a mode: not a request.
        std::env::set_var(POLICY_ENV, "always");
        std::env::set_var(ATTACKS_ENV, " Enforce ");
        assert_eq!(
            StartRequest::take_from_env(),
            StartRequest {
                policy: None,
                attacks: Some("enforce".to_string())
            }
        );

        // The policy trigger alone takes a quarantine.
        std::env::set_var(POLICY_ENV, "quarantine");
        std::env::set_var(ATTACKS_ENV, "quarantine");
        assert_eq!(
            StartRequest::take_from_env(),
            StartRequest {
                policy: Some("quarantine".to_string()),
                attacks: None
            }
        );
    }

    #[test]
    fn a_conf_mode_is_optional_and_checked() {
        assert_eq!(mode_from_conf(POLICY_KEY, ""), Ok(None));
        assert_eq!(mode_from_conf(POLICY_KEY, "  "), Ok(None));
        for mode in POLICY_MODES {
            assert_eq!(mode_from_conf(POLICY_KEY, mode), Ok(Some(mode.to_string())));
        }
        assert_eq!(
            mode_from_conf(POLICY_KEY, "lock").expect_err("not a mode"),
            "agent_kill_switch_policy 'lock' is not one of off, warn, enforce, quarantine"
        );
        assert_eq!(
            mode_from_conf(ATTACKS_KEY, "quarantine").expect_err("not a mode of this trigger"),
            "agent_kill_switch_attacks 'quarantine' is not one of off, warn, enforce"
        );
        assert_eq!(
            mode_from_conf(ATTACKS_KEY, " Enforce "),
            Ok(Some("enforce".to_string()))
        );
        let refusal = mode_from_conf(ATTACKS_KEY, "true").expect_err("not a mode");
        assert_eq!(
            refusal,
            "agent_kill_switch_attacks 'true' is not one of off, warn, enforce"
        );
    }

    fn quarantine_report(files: &[(&str, &str, &str)]) -> AgentQuarantineReport {
        AgentQuarantineReport {
            measured: true,
            detail: String::new(),
            files: files
                .iter()
                .map(|(path, state, detail)| {
                    edamame_foundation::process_control::AgentQuarantineFile {
                        agent: "claude_code".to_string(),
                        path: path.to_string(),
                        state: state.to_string(),
                        detail: detail.to_string(),
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn a_release_of_every_quarantine_says_what_was_released_and_fails_when_a_lock_is_left() {
        let (code, lines) = release_all_result(&quarantine_report(&[]));
        assert_eq!(code, 0);
        assert_eq!(
            texts(&lines),
            ["Agent quarantine: no program is quarantined"]
        );

        // A program removed since is not a lock that is left.
        let (code, lines) = release_all_result(&quarantine_report(&[
            ("/opt/a", "open", ""),
            ("/opt/b", "missing", ""),
        ]));
        assert_eq!(code, 0);
        assert!(lines[0].text.contains("1 program(s) released, 0 left"));

        // One whose folder is away may still be locked when it comes back.
        for state in ["missing", "failed"] {
            let (code, lines) = release_all_result(&quarantine_report(&[(
                "/home/u/.local/bin/claude",
                state,
                QUARANTINE_AWAY,
            )]));
            assert_eq!(code, 1, "{state}");
            assert!(lines[0].warn, "{state}");
            assert!(lines[0].text.contains("/home/u/.local/bin/claude"));
            assert!(lines[1]
                .text
                .contains("0 program(s) released, 0 left, 1 not reached"));
        }

        for state in ["locked", "failed", "refused", "a state of a later version"] {
            let (code, lines) = release_all_result(&quarantine_report(&[
                ("/opt/a", "open", ""),
                ("/opt/b", state, "read-only file system"),
            ]));
            assert_eq!(code, 1, "{state}");
            assert!(lines[0].warn, "{state}");
            assert!(lines[0].text.contains("/opt/b"), "{state}");
            assert!(lines[0].text.contains("read-only file system"), "{state}");
            assert!(lines[1].text.contains("1 program(s) released, 1 left"));
        }
    }

    #[test]
    fn a_release_macos_refused_says_what_to_do() {
        let mut report = quarantine_report(&[("claude_desktop", "failed", "why")]);
        assert!(!release_all_result(&report)
            .1
            .iter()
            .any(|line| line.text == BY_HAND_ON_MACOS));
        report.files[0].detail = QUARANTINE_MACOS_REFUSES.to_string();
        let (code, lines) = release_all_result(&report);
        assert_eq!(code, 1);
        assert!(lines
            .iter()
            .any(|line| line.warn && line.text == BY_HAND_ON_MACOS));
    }

    #[test]
    fn a_release_that_measured_nothing_is_not_read_as_nothing_quarantined() {
        let mut report = quarantine_report(&[]);
        report.measured = false;
        report.detail = "the ledger could not be read".to_string();
        let (code, lines) = release_all_result(&report);
        assert_eq!(code, 1);
        assert!(lines[0].warn);
        assert!(lines[0].text.contains("the ledger could not be read"));
        // A platform that never locks has nothing to release.
        report.detail = AGENT_QUARANTINE_UNSUPPORTED.to_string();
        assert_eq!(release_all_result(&report).0, 0);
    }

    /// An ordinary account does not see the locks of the system's service:
    /// what it found is said, never that nothing is quarantined.
    #[test]
    fn a_release_without_administrator_rights_does_not_say_nothing_is_quarantined() {
        let nothing = quarantine_report(&[]);
        let (code, lines) = for_this_account(release_all_result(&nothing), true);
        assert_eq!(code, 0);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, NOTHING_QUARANTINED);
        let (code, lines) = for_this_account(release_all_result(&nothing), false);
        assert_eq!(code, 1);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].warn && lines[0].text.contains("without administrator rights"));
        // What a daemon of that account locked is still released and told.
        let own = quarantine_report(&[("/home/me/.local/bin/claude", QUARANTINE_OPEN, "released")]);
        let (code, lines) = for_this_account(release_all_result(&own), false);
        assert_eq!(code, 1);
        assert!(lines[0].text.contains("1 program(s) released"));
        assert!(lines[1].text.contains("without administrator rights"));
    }

    #[test]
    #[serial_test::serial(process_env)]
    fn the_release_command_takes_no_argument() {
        let matches = build_cli()
            .try_get_matches_from(["edamame_posture", RELEASE_ALL_COMMAND])
            .expect("parses");
        assert_eq!(matches.subcommand_name(), Some(RELEASE_ALL_COMMAND));
        assert!(build_cli()
            .try_get_matches_from(["edamame_posture", RELEASE_ALL_COMMAND, "claude_code"])
            .is_err());
    }

    #[test]
    fn the_setter_answer_is_read_as_success_or_reason() {
        assert_eq!(setter_refusal(r#"{"success":true}"#), None);
        assert_eq!(
            setter_refusal(
                r#"{"success":false,"error":"managed: the agent kill switch is set by your organization"}"#
            )
            .as_deref(),
            Some("managed: the agent kill switch is set by your organization")
        );
        assert_eq!(
            setter_refusal("not json").as_deref(),
            Some("the setting was not answered")
        );
        assert_eq!(
            setter_refusal(r#"{"success":false}"#).as_deref(),
            Some("the setting was not answered")
        );
    }

    #[test]
    fn a_start_without_a_flag_never_calls_the_setter() {
        let line = apply_start_request_with(
            &StartRequest::default(),
            || panic!("nothing is read without a flag"),
            |_, _| panic!("the setter is not called without a flag"),
        );
        assert_eq!(
            line,
            Line::info(
                "Kill switch: no mode given at start, the stored setting is left as it is"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_start_with_one_flag_sends_the_stored_mode_of_the_other() {
        let sent = std::cell::RefCell::new(None);
        let line = apply_start_request_with(
            &StartRequest {
                policy: None,
                attacks: Some("warn".to_string()),
            },
            || Some(("enforce".to_string(), "off".to_string())),
            |policy, attacks| {
                *sent.borrow_mut() = Some((policy, attacks));
                r#"{"success":true}"#.to_string()
            },
        );
        assert_eq!(
            sent.into_inner(),
            Some(("enforce".to_string(), "warn".to_string()))
        );
        assert_eq!(
            line,
            Line::info("Kill switch: set at start: policy enforce, attacks warn".to_string())
        );
    }

    /// While the core has not read its setting, the modes it reports are
    /// its defaults. One flag alone is then not applied, so that the other
    /// trigger's stored mode is not overwritten by a default; both flags
    /// need nothing stored and are applied.
    #[test]
    fn one_flag_is_not_applied_over_a_setting_that_is_not_read() {
        let unread = status("off", "off", "inactive", "the setting is not read yet");
        assert_eq!(stored_modes(&unread), None);
        let read = status("enforce", "off", "inactive", "protection is off");
        assert_eq!(
            stored_modes(&read),
            Some(("enforce".to_string(), "off".to_string()))
        );
        assert_eq!(
            stored_modes(&status("off", "off", "inactive", "switched off")),
            Some(("off".to_string(), "off".to_string()))
        );

        let line = apply_start_request_with(
            &StartRequest {
                policy: None,
                attacks: Some("enforce".to_string()),
            },
            || stored_modes(&unread),
            |_, _| panic!("the setter is not called with a guessed mode"),
        );
        assert!(line.warn);
        assert!(line.text.starts_with(
            "Kill switch: the mode given at start was not applied: the stored setting could not be read"
        ));

        let sent = std::cell::RefCell::new(None);
        let line = apply_start_request_with(
            &StartRequest {
                policy: Some("warn".to_string()),
                attacks: Some("enforce".to_string()),
            },
            || panic!("both flags: nothing stored is read"),
            |policy, attacks| {
                *sent.borrow_mut() = Some((policy, attacks));
                r#"{"success":true}"#.to_string()
            },
        );
        assert_eq!(
            sent.into_inner(),
            Some(("warn".to_string(), "enforce".to_string()))
        );
        assert!(!line.warn);
    }

    #[test]
    fn a_refusal_of_the_setter_is_a_warning_not_an_error_of_the_start() {
        let both = StartRequest {
            policy: Some("off".to_string()),
            attacks: Some("off".to_string()),
        };
        let line = apply_start_request_with(
            &both,
            || Some(("enforce".to_string(), "enforce".to_string())),
            |_, _| {
                r#"{"success":false,"error":"managed: the agent kill switch is set by your organization"}"#
                    .to_string()
            },
        );
        assert!(line.warn);
        assert_eq!(
            line.text,
            "Kill switch: the modes given at start (policy off, attacks off) were refused: managed: the agent kill switch is set by your organization. The daemon goes on with the modes in force; agent-kill-switch-status shows them"
        );
        // An organization's name the log does not carry as written: the
        // refusal still reads as the organization's.
        let line = apply_start_request_with(
            &both,
            || Some(("enforce".to_string(), "enforce".to_string())),
            |_, _| {
                r#"{"success":false,"error":"managed: the agent kill switch is set by Soci\u00e9t\u00e9 <A/B>"}"#
                    .to_string()
            },
        );
        assert!(line
            .text
            .contains("were refused: managed: the modes are set and locked by the organization."));
    }

    fn status(policy: &str, attacks: &str, state: &str, detail: &str) -> AgentKillSwitchStatusAPI {
        let effective = |mode: &str| {
            if state == "inactive" {
                "off".to_string()
            } else {
                mode.to_string()
            }
        };
        AgentKillSwitchStatusAPI {
            policy_mode: policy.to_string(),
            attack_mode: attacks.to_string(),
            policy_effective: effective(policy),
            attack_effective: effective(attacks),
            managed: false,
            locked: false,
            state: state.to_string(),
            state_detail: detail.to_string(),
            notice_secs: 60,
            blocked: Vec::new(),
            recent_stops: Vec::new(),
            quarantine_releases_pending: 0,
        }
    }

    fn cause(kind: &str, key: &str, condition: &str) -> BlockCauseAPI {
        BlockCauseAPI {
            kind: kind.to_string(),
            key: key.to_string(),
            condition: condition.to_string(),
        }
    }

    fn blocked(agent: &str, state: &str, causes: Vec<BlockCauseAPI>) -> BlockedAgentAPI {
        BlockedAgentAPI {
            agent: agent.to_string(),
            state: state.to_string(),
            causes,
            source: "Engineering".to_string(),
            since: "2026-12-29T14:02:10+00:00".to_string(),
            notice_deadline: String::new(),
            running: true,
            closes_host: false,
            open_in_editor: false,
            stops: 0,
            last_stop_at: String::new(),
            quarantine: String::new(),
            quarantine_detail: String::new(),
            quarantine_files: 0,
            quarantine_restored: 0,
            quarantine_last_restored_at: String::new(),
        }
    }

    fn stop(at: &str, agent: &str, trigger: &str, outcome: &str, processes: u32) -> AgentStopAPI {
        AgentStopAPI {
            at: at.to_string(),
            agent: agent.to_string(),
            trigger: trigger.to_string(),
            mode: if outcome == "would_stop" {
                "warn".to_string()
            } else {
                "enforce".to_string()
            },
            processes,
            outcome: outcome.to_string(),
            detail: format!("{} stopped", processes),
            finding_id: String::new(),
        }
    }

    fn texts(lines: &[Line]) -> Vec<&str> {
        lines.iter().map(|line| line.text.as_str()).collect()
    }

    #[test]
    fn the_status_line_says_the_modes_and_why_they_are_not_in_force() {
        assert_eq!(
            status_line(&status("off", "off", "inactive", "switched off")),
            Line::info("Kill switch: off: policy off, attacks off".to_string())
        );
        assert_eq!(
            status_line(&status("enforce", "warn", "ready", "")),
            Line::info("Kill switch: in force: policy enforce, attacks warn".to_string())
        );
        assert_eq!(
            status_line(&status("enforce", "off", "inactive", "protection is off")),
            Line::warn(
                "Kill switch: not in force: policy enforce, attacks off are set, but protection is off. No agent is stopped"
                    .to_string()
            )
        );
        let degraded = status_line(&status(
            "enforce",
            "enforce",
            "degraded",
            "the helper is not available",
        ));
        assert!(degraded.warn);
        assert!(degraded
            .text
            .starts_with("Kill switch: certifies nothing: "));
        assert!(degraded
            .text
            .contains("the running agents cannot be read (the helper is not available)"));
        // What is said of named agents takes nothing from the others, and a
        // lock that is not in force nothing from the stop: the line does not
        // say that no agent is stopped.
        for detail in [
            "quarantine not in force: claude_code",
            "quarantine plan not validated on this platform: pi; quarantine not in force: claude_code, codex",
            "no stop plan on this platform: goose; stop plan not validated on this platform: pi",
        ] {
            let unlocked = status_line(&status("quarantine", "off", "degraded", detail));
            assert_eq!(
                unlocked,
                Line::warn(format!(
                    "Kill switch: in force, but not in full for every agent: policy quarantine, attacks off ({detail})"
                ))
            );
        }
        let both = status_line(&status(
            "quarantine",
            "off",
            "degraded",
            "the helper is not available; quarantine not in force: claude_code",
        ));
        assert!(both.text.contains("No agent is stopped until they can be"));
        let no_verdict = status_line(&status(
            "enforce",
            "off",
            "cannot_tell",
            "no answer from the Hub",
        ));
        assert!(no_verdict.warn);
        assert!(no_verdict
            .text
            .starts_with("Kill switch: certifies nothing: policy enforce, attacks off are set, but a trigger cannot tell (no answer from the Hub)."));
        assert!(no_verdict.text.contains("makes and lifts no block"));
        // The attack trigger cannot tell either (its detector is off, or
        // nothing confirms a finding): the line names that reason and does
        // not lay it on the AI policy check, which may have answered.
        for detail in [
            "no adjudicator confirms attack findings",
            "the attack pattern detector is off",
            "no answer from the Hub; no adjudicator confirms attack findings",
        ] {
            let blind = status_line(&status("off", "enforce", "cannot_tell", detail));
            assert!(blind.warn);
            assert!(
                blind
                    .text
                    .contains(&format!("a trigger cannot tell ({detail})")),
                "{}",
                blind.text
            );
            assert!(!blind.text.contains("AI policy check"), "{}", blind.text);
            assert!(!blind.text.contains("withheld"), "{}", blind.text);
        }

        let mut managed = status("enforce", "warn", "ready", "");
        managed.managed = true;
        assert_eq!(
            status_line(&managed).text,
            "Kill switch: in force: policy enforce, attacks warn (set by the organization)"
        );
        managed.locked = true;
        assert_eq!(
            status_line(&managed).text,
            "Kill switch: in force: policy enforce, attacks warn (set and locked by the organization)"
        );
    }

    #[test]
    fn the_watch_says_a_notice_a_block_a_stop_and_a_lift_once_each() {
        let before = status("enforce", "off", "ready", "");
        let mut watch = KillSwitchWatch::starting_from(&before, &serde_json::json!([]));

        // The start: the modes in force.
        assert_eq!(
            texts(&watch.note(&before)),
            vec!["Kill switch: in force: policy enforce, attacks off"]
        );
        // Nothing changed: nothing said.
        assert!(watch.note(&before).is_empty());

        // A notice starts.
        let mut notice = before.clone();
        notice.blocked = vec![blocked(
            "claude_code",
            "notice",
            vec![cause("agent", "claude_code", "admin_user")],
        )];
        assert_eq!(
            texts(&watch.note(&notice)),
            vec!["Kill switch: violation: claude_code breaks the AI policy (agent claude_code on a host with admin_user). It is stopped after a notice of 60 seconds, and each time it starts until the cause is fixed"]
        );
        assert!(watch.note(&notice).is_empty());

        // The notice ends: blocked, and stopped.
        let mut stopped = before.clone();
        stopped.blocked = vec![blocked(
            "claude_code",
            "blocked",
            vec![cause("agent", "claude_code", "admin_user")],
        )];
        stopped.recent_stops = vec![stop(
            "2026-12-29T14:09:41+00:00",
            "claude_code",
            "policy",
            "stopped",
            3,
        )];
        assert_eq!(
            texts(&watch.note(&stopped)),
            vec![
                "Kill switch: violation: claude_code is blocked (agent claude_code on a host with admin_user). It is stopped each time it starts until the cause is fixed",
                "Kill switch: violation: claude_code stopped (AI policy check): 3 process(es), outcome stopped",
            ]
        );
        assert!(watch.note(&stopped).is_empty());

        // The device complies again: the block is lifted; the stop stays in
        // the status and is not said twice.
        let mut lifted = stopped.clone();
        lifted.blocked.clear();
        assert_eq!(
            texts(&watch.note(&lifted)),
            vec!["Kill switch: block lifted: claude_code may run again"]
        );
        assert!(watch.note(&lifted).is_empty());
    }

    /// Cline in an editor: nothing stops it there, and a pipeline that reads
    /// "is stopped each time it starts" must read that too.
    #[test]
    fn an_agent_an_open_editor_holds_is_said_once_until_the_editor_is_closed() {
        let mut now = status("enforce", "off", "ready", "");
        now.blocked = vec![blocked(
            "cline",
            "blocked",
            vec![cause("agent", "cline", "")],
        )];
        now.blocked[0].open_in_editor = true;
        let mut watch = KillSwitchWatch::starting_from(&now, &serde_json::json!([]));
        let said = "Kill switch: certifies nothing: an editor that holds the extension of cline is open. An editor is never closed for an agent, so cline is not stopped there";
        let lines = watch.note(&now);
        assert_eq!(lines.last().map(|line| line.text.as_str()), Some(said));
        assert!(lines.iter().all(|line| line.warn || line.text != said));
        assert!(watch.note(&now).is_empty());

        now.blocked[0].open_in_editor = false;
        assert!(watch.note(&now).is_empty());
        now.blocked[0].open_in_editor = true;
        assert_eq!(texts(&watch.note(&now)), vec![said]);
    }

    #[test]
    fn a_quarantine_is_said_when_it_holds_when_it_does_not_and_when_it_was_undone() {
        let before = status("quarantine", "off", "ready", "");
        let mut watch = KillSwitchWatch::starting_from(&before, &serde_json::json!([]));
        assert_eq!(
            texts(&watch.note(&before)),
            vec!["Kill switch: in force: policy quarantine, attacks off"]
        );
        let with = |state: &str, quarantine: &str, detail: &str, files: u32, restored: u32| {
            let mut now = before.clone();
            let mut agent = blocked(
                "claude_code",
                state,
                vec![cause("agent", "claude_code", "admin_user")],
            );
            agent.quarantine = quarantine.to_string();
            agent.quarantine_detail = detail.to_string();
            agent.quarantine_files = files;
            agent.quarantine_restored = restored;
            now.blocked = vec![agent];
            now
        };

        // The block comes first; its order is on its way: no gap to report.
        let lines = watch.note(&with("blocked", "wanted", "", 0, 0));
        assert_eq!(lines.len(), 1);
        assert!(lines[0].text.contains("claude_code is blocked"));

        let quarantined = with("quarantined", "applied", "", 2, 0);
        let lines = watch.note(&quarantined);
        assert_eq!(
            texts(&lines),
            vec!["Kill switch: violation: claude_code is quarantined (agent claude_code on a host with admin_user). 2 program(s) of its own cannot be started until the cause is fixed"]
        );
        assert!(lines[0].warn);
        assert!(watch.note(&quarantined).is_empty());

        // Undone by someone, applied again: said each time it happens.
        let undone = with("quarantined", "applied", "", 2, 1);
        assert_eq!(
            texts(&watch.note(&undone)),
            vec!["Kill switch: violation: the quarantine of claude_code was undone outside EDAMAME and is applied again (1 time(s) so far)"]
        );
        assert!(watch.note(&undone).is_empty());

        // Not in force: never silent, never read as quarantined.
        for (word, says) in [
            ("partial", "a part of its programs only"),
            ("failed", "could not be put in force"),
            ("not_validated", "not measured for this agent"),
            ("unsupported", "does not exist on this platform"),
            ("cannot_tell", "cannot be read"),
            ("a word of a later version", "does not know"),
        ] {
            let gap = with("blocked", word, "the helper does not answer", 0, 1);
            let lines = watch.note(&gap);
            let line = lines
                .iter()
                .find(|line| line.text.contains("the quarantine of claude_code"))
                .unwrap_or_else(|| panic!("{word}: {lines:?}"));
            assert!(line.warn, "{word}");
            assert!(line.text.contains("certifies nothing"), "{word}");
            assert!(line.text.contains(says), "{word}: {}", line.text);
            assert!(line.text.contains("the helper does not answer"), "{word}");
            assert!(watch.note(&gap).is_empty(), "{word} is said once");
        }

        // Lifted, and the programs are still locked: said until it is done.
        let mut lifted = before.clone();
        lifted.quarantine_releases_pending = 1;
        let lines = watch.note(&lifted);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].text.contains("claude_code may run again"));
        assert!(lines[1].warn);
        assert!(lines[1].text.contains("still quarantined"));
        assert!(watch.note(&lifted).is_empty());
        assert_eq!(
            texts(&watch.note(&before)),
            vec!["Kill switch: every quarantine that ended is removed"]
        );
    }

    /// A daemon that starts says what holds now, not what was undone before.
    #[test]
    fn an_undone_quarantine_from_before_the_start_is_not_news() {
        let mut now = status("quarantine", "off", "ready", "");
        let mut agent = blocked("cursor", "quarantined", Vec::new());
        agent.quarantine = "applied".to_string();
        agent.quarantine_files = 1;
        agent.quarantine_restored = 7;
        now.blocked = vec![agent];
        let mut watch = KillSwitchWatch::starting_from(&now, &serde_json::json!([]));
        let lines = watch.note(&now);
        assert!(lines
            .iter()
            .any(|line| line.text.contains("cursor is quarantined")));
        assert!(!lines.iter().any(|line| line.text.contains("undone")));
    }

    #[test]
    fn warn_mode_says_what_would_be_stopped_and_stops_before_the_daemon_are_not_news() {
        let mut before = status("warn", "warn", "ready", "");
        before.recent_stops = vec![stop(
            "2026-12-28T09:00:00+00:00",
            "codex",
            "attack",
            "would_stop",
            1,
        )];
        let mut watch = KillSwitchWatch::starting_from(&before, &serde_json::json!([]));
        // The stop recorded before this daemon is not said again.
        assert_eq!(
            texts(&watch.note(&before)),
            vec!["Kill switch: in force: policy warn, attacks warn"]
        );

        let mut now = before.clone();
        now.blocked = vec![blocked(
            "cursor",
            "would_block",
            vec![cause("mcp_server", "gojiberry", "")],
        )];
        now.recent_stops.insert(
            0,
            stop(
                "2026-12-29T13:40:12+00:00",
                "cursor",
                "policy",
                "would_stop",
                2,
            ),
        );
        assert_eq!(
            texts(&watch.note(&now)),
            vec![
                "Kill switch: violation, warn only: cursor breaks the AI policy (mcp_server gojiberry). It would be stopped; nothing is stopped in warn mode",
                "Kill switch: violation, warn only: cursor would be stopped (AI policy check): 2 process(es) running, nothing was stopped",
            ]
        );

        let mut cleared = now.clone();
        cleared.blocked.clear();
        assert_eq!(
            texts(&watch.note(&cleared)),
            vec!["Kill switch: cursor would no longer be stopped"]
        );
    }

    #[test]
    fn a_stop_that_was_refused_is_said_and_not_read_as_stopped() {
        let before = status("enforce", "off", "ready", "");
        let mut watch = KillSwitchWatch::starting_from(&before, &serde_json::json!([]));
        watch.note(&before);

        let mut refused = before.clone();
        let mut record = stop(
            "2026-12-29T15:00:00+00:00",
            "claude_code",
            "policy",
            "refused",
            2,
        );
        record.detail = "2 refused".to_string();
        refused.recent_stops = vec![record];
        let lines = watch.note(&refused);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].warn);
        assert_eq!(
            lines[0].text,
            "Kill switch: certifies nothing: claude_code could not be stopped (AI policy check): 2 process(es), outcome refused (2 refused). A daemon that does not run as root or as an administrator cannot stop another account's processes"
        );

        let mut partly = refused.clone();
        partly.recent_stops.insert(
            0,
            stop("2026-12-29T15:01:00+00:00", "cursor", "attack", "partly", 4),
        );
        let lines = watch.note(&partly);
        assert_eq!(lines.len(), 1);
        assert!(lines[0]
            .text
            .starts_with("Kill switch: certifies nothing: cursor could not be stopped in full (attack pattern check): 4 process(es), outcome partly"));
    }

    #[test]
    fn a_degraded_reading_is_said_when_it_starts_and_when_it_ends() {
        let ready = status("enforce", "off", "ready", "");
        let mut watch = KillSwitchWatch::starting_from(&ready, &serde_json::json!([]));
        watch.note(&ready);

        let degraded = status("enforce", "off", "degraded", "the helper did not answer");
        let lines = watch.note(&degraded);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].warn);
        assert!(lines[0].text.contains("the helper did not answer"));
        assert!(watch.note(&degraded).is_empty());

        assert_eq!(
            texts(&watch.note(&ready)),
            vec!["Kill switch: in force: policy enforce, attacks off"]
        );
    }

    #[test]
    fn the_log_carries_names_and_counts_only() {
        let mut held = status("enforce", "off", "ready", "");
        held.blocked = vec![blocked(
            "/Users/someone/bin/agent --token abc",
            "blocked",
            vec![
                cause("mcp_server", "/home/someone/.config/server.js", ""),
                cause("agent", "claude_code", "admin_user"),
                cause("skill", "deploy", ""),
                cause("skill", "other", ""),
            ],
        )];
        let mut record = stop(
            "2026-12-29T15:00:00+00:00",
            "claude_code",
            "policy",
            "failed",
            1,
        );
        record.detail = "kill /home/someone/.local/bin/claude --resume: denied".to_string();
        held.recent_stops = vec![record];
        held.state = "degraded".to_string();
        held.state_detail = "C:\\Users\\someone\\agent.exe did not answer".to_string();

        let mut watch = KillSwitchWatch::starting_from(
            &status("off", "off", "inactive", ""),
            &serde_json::json!([]),
        );
        let lines = watch.note(&held);
        assert_eq!(lines.len(), 3);
        for line in &lines {
            assert!(line.text.starts_with("Kill switch: "), "{}", line.text);
            for leak in ["someone", "/home", "/Users", "--token", "--resume", "C:\\"] {
                assert!(!line.text.contains(leak), "'{leak}' in: {}", line.text);
            }
        }
        assert!(lines[0].text.contains("(detail withheld)"));
        assert!(lines[1]
            .text
            .contains("an agent (name withheld) is blocked"));
        assert!(lines[1].text.contains(
            "mcp_server (name withheld), agent claude_code on a host with admin_user, skill deploy, 1 more"
        ));
        assert!(lines[2].text.contains("outcome failed (detail withheld)"));
    }

    fn notification(id: &str, kind: &str, severity: &str, title: &str) -> serde_json::Value {
        serde_json::json!({
            "notification_id": id,
            "timestamp": "2026-12-29T15:00:00Z",
            "source": kind,
            "severity": severity,
            "title": title,
            "body": format!("body of {id}"),
            "route": "/agents",
            "section": "Agents",
            "arguments": {}
        })
    }

    #[test]
    fn each_kill_switch_notification_is_relayed_once_and_older_ones_never() {
        let old = serde_json::json!([
            notification("n0", KIND_KILL_SWITCH_STOPPED, "HIGH", "AI agent stopped"),
            notification("s0", "score_decreased", "MEDIUM", "Score decreased"),
        ]);
        let mut watch = KillSwitchWatch::starting_from(&status("off", "off", "inactive", ""), &old);
        // What the history held before this daemon is not sent again.
        assert!(watch.new_notifications(&old).is_empty());

        let mut entries = old.as_array().unwrap().clone();
        let kinds = [
            (KIND_KILL_SWITCH_NOTICE, "HIGH", "AI agent will be stopped"),
            (KIND_KILL_SWITCH_STOPPED, "CRITICAL", "AI agent stopped"),
            (
                KIND_KILL_SWITCH_WOULD_STOP,
                "MEDIUM",
                "AI agent would be stopped",
            ),
            (
                KIND_KILL_SWITCH_DEGRADED,
                "MEDIUM",
                "Agent kill switch degraded",
            ),
            (
                KIND_KILL_SWITCH_SWITCHED_OFF,
                "HIGH",
                "Agent kill switch turned down",
            ),
            (KIND_KILL_SWITCH_QUARANTINED, "HIGH", "AI agent quarantined"),
            (
                KIND_KILL_SWITCH_QUARANTINE_RESTORED,
                "HIGH",
                "AI agent quarantined again",
            ),
            (
                KIND_KILL_SWITCH_QUARANTINE_LIFTED,
                "LOW",
                "AI agent quarantine removed",
            ),
        ];
        for (i, (kind, severity, title)) in kinds.iter().enumerate() {
            entries.push(notification(&format!("n{}", i + 1), kind, severity, title));
        }
        // Another kind of the core's is not the switch's: not relayed here.
        entries.push(notification("s1", "new_devices", "MEDIUM", "New devices"));
        let history = serde_json::Value::Array(entries);

        let news = watch.new_notifications(&history);
        assert_eq!(
            news.iter().map(|n| n.kind.as_str()).collect::<Vec<_>>(),
            kinds.iter().map(|(kind, _, _)| *kind).collect::<Vec<_>>(),
            "each kind of the switch, oldest first"
        );
        assert_eq!(news[0].title, "AI agent will be stopped");
        assert_eq!(news[0].body, "body of n1");
        // Once.
        assert!(watch.new_notifications(&history).is_empty());
        // A history that could not be read tells nothing and forgets nothing.
        assert!(watch.new_notifications(&serde_json::Value::Null).is_empty());
        assert!(watch.new_notifications(&history).is_empty());
    }

    /// The attack trigger's notice is in no list of the status: the log line
    /// comes from the core's notification, with the agent, the check and the
    /// seconds, and nothing else of its text.
    #[test]
    fn an_attack_notice_is_said_from_the_notification_with_names_and_seconds_only() {
        let mut entry = notification(
            "a1",
            KIND_KILL_SWITCH_NOTICE,
            "CRITICAL",
            "AI agent will be stopped",
        );
        entry["arguments"] = serde_json::json!({
            "agent": "cursor",
            "trigger": "attack",
            "reason": "token_exfiltration",
            "notice_secs": "60",
            "application": "Cursor.app",
            "closes_host": "true",
            "finding_id": "token_exfiltration:4f2a"
        });
        let mut watch = KillSwitchWatch::default();
        let news = watch.new_notifications(&serde_json::json!([entry.clone()]));
        assert_eq!(news.len(), 1);
        let line = attack_notice_line(&news[0]).expect("an attack notice has its line");
        assert!(line.warn);
        assert_eq!(
            line.text,
            "Kill switch: violation: a confirmed Critical attack pattern is attributed to cursor (token_exfiltration). It is stopped after a notice of 60 seconds; stopping it closes the application it runs in"
        );

        // A value that is not a plain name or a number is left out.
        entry["arguments"]["agent"] = serde_json::json!("/Users/alice/bin/agent --token=abc");
        entry["arguments"]["reason"] = serde_json::json!("read of /Users/alice/.ssh/id_ed25519");
        entry["arguments"]["notice_secs"] = serde_json::json!("60; rm");
        entry["notification_id"] = serde_json::json!("a2");
        let news = watch.new_notifications(&serde_json::json!([entry]));
        let line = attack_notice_line(&news[0]).unwrap();
        assert!(
            !line.text.contains("alice")
                && !line.text.contains("token=")
                && !line.text.contains("; rm")
                && !line.text.contains("id_ed25519")
        );
        assert!(line
            .text
            .contains("an agent (name withheld) (check name withheld)"));
        assert!(line.text.contains("a notice of some seconds"));

        // The policy's notice is in the status and said from there; the
        // other kinds have their own lines.
        let mut policy = notification(
            "p1",
            KIND_KILL_SWITCH_NOTICE,
            "HIGH",
            "AI agent will be stopped",
        );
        policy["arguments"] =
            serde_json::json!({"agent": "cursor", "trigger": "policy", "notice_secs": "60"});
        let mut stopped = notification(
            "p2",
            KIND_KILL_SWITCH_STOPPED,
            "CRITICAL",
            "AI agent stopped",
        );
        stopped["arguments"] = serde_json::json!({"agent": "cursor", "trigger": "attack"});
        let news = watch.new_notifications(&serde_json::json!([policy, stopped]));
        assert_eq!(news.len(), 2);
        assert!(news.iter().all(|n| attack_notice_line(n).is_none()));
    }

    #[test]
    fn a_flood_of_one_kind_is_held_back_and_said_once_while_the_other_kinds_go_on() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut budget = RelayBudget::default();

        // A program that turns the switch down every 30 seconds: the first
        // ones are sent.
        for n in 0..RELAY_MAX_PER_KIND as u64 {
            assert_eq!(
                budget.decide(KIND_KILL_SWITCH_SWITCHED_OFF, at(n * 30)),
                Relay::Send,
                "notification {n}"
            );
        }
        // The next one is held back and the channels are told, once.
        let over = RELAY_MAX_PER_KIND as u64 * 30;
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_SWITCHED_OFF, at(over)),
            Relay::HoldBackAndSay
        );
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_SWITCHED_OFF, at(over + 30)),
            Relay::HoldBack
        );
        // Another kind is not held back by it: a stop is still told.
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_STOPPED, at(over + 30)),
            Relay::Send
        );
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_NOTICE, at(over + 31)),
            Relay::Send
        );

        // A whole hour of it, one every 30 seconds: what reaches a channel
        // stays within the limit of each window, with one line that says so.
        let mut budget = RelayBudget::default();
        let (mut sent, mut said) = (0, 0);
        for n in 0..120u64 {
            match budget.decide(KIND_KILL_SWITCH_SWITCHED_OFF, at(n * 30)) {
                Relay::Send => sent += 1,
                Relay::HoldBackAndSay => said += 1,
                Relay::HoldBack => {}
            }
        }
        let windows = 3600 / RELAY_WINDOW.as_secs() as usize;
        assert!(sent <= windows * RELAY_MAX_PER_KIND, "sent {sent}");
        assert!(sent >= RELAY_MAX_PER_KIND, "sent {sent}");
        assert!(said >= 1 && said <= windows, "said {said}");
        assert!(sent + said < 120, "sent {sent}, said {said}");

        // Once the window has passed, the kind is sent again.
        let mut budget = RelayBudget::default();
        for _ in 0..RELAY_MAX_PER_KIND {
            assert_eq!(budget.decide(KIND_KILL_SWITCH_STOPPED, at(0)), Relay::Send);
        }
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_STOPPED, at(1)),
            Relay::HoldBackAndSay
        );
        assert_eq!(
            budget.decide(KIND_KILL_SWITCH_STOPPED, at(RELAY_WINDOW.as_secs())),
            Relay::Send
        );
    }

    #[test]
    fn the_held_back_message_names_the_kind_the_device_and_where_to_read() {
        let message = held_back_message(KIND_KILL_SWITCH_SWITCHED_OFF, "runner-7");
        assert_eq!(
            message.title,
            "Agent kill switch: notifications held back on runner-7"
        );
        assert!(message.body.contains("kill_switch_switched_off"));
        assert!(message.body.contains("agent-kill-switch-status"));
        assert_eq!(message.severity, NotificationSeverity::Warning);
        // A kind that is not a plain name is not passed on.
        let odd = held_back_message("x /etc/passwd", "");
        assert_eq!(odd.title, "Agent kill switch: notifications held back");
        assert!(!odd.body.contains("/etc/passwd"));
    }

    #[test]
    fn a_relayed_notification_keeps_the_text_of_the_core_and_names_the_device() {
        let relayed = Relayed {
            kind: KIND_KILL_SWITCH_STOPPED.to_string(),
            severity: "CRITICAL".to_string(),
            title: "AI agent stopped".to_string(),
            body: "claude_code was stopped after a confirmed Critical attack pattern (token_exfiltration). Review the finding before you start it again.".to_string(),
            arguments: BTreeMap::new(),
        };
        let message = relay_message(&relayed, "runner-1");
        assert_eq!(message.title, "AI agent stopped on runner-1");
        assert_eq!(message.body, relayed.body);
        assert_eq!(message.severity, NotificationSeverity::Critical);

        let high = Relayed {
            severity: "HIGH".to_string(),
            ..relayed.clone()
        };
        let message = relay_message(&high, "");
        assert_eq!(message.title, "AI agent stopped");
        assert_eq!(message.severity, NotificationSeverity::Warning);
    }
}
