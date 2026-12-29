#!/usr/bin/env bash
# Run a suite of CVE detection scenarios against a running edamame_posture
# daemon and record detection outcomes as JSON.
#
# The trigger scripts are vendored in tests/security/triggers/ and staged into
# a scratch directory by the caller. This script orchestrates: cleanup, trigger
# launch, detector tick, detection verification using edamame_cli RPCs, and
# JSON result recording.
#
# Usage:
#   run_cve_detection.sh \
#     --triggers-dir <dir> \
#     --output-dir <dir> \
#     [--trigger-duration <seconds>]     # default: 300
#     [--post-wait <seconds>]            # default: 5
#     [--cooldown <seconds>]             # default: 8
#     [--poll-attempts <count>]          # default: 6
#     [--poll-interval <seconds>]        # default: 30
#     [--readiness-wait <seconds>]       # default: 120
#     [--agent-type <string>]            # default: openclaw
#     [--scenarios <comma,separated>]    # default: the full CVE scenario set
#     [--export-matched <count>]         # default: 3 (0: no alertable export)
#
# Detection timing defaults are tuned so iForest has enough observation time on
# the token-exfil scenarios; see the per-flag defaults below.
#
# Environment:
#   EDAMAME_CLI        path to edamame_cli binary (mandatory)
#   PYTHON             path to python3 (default: python3)
#
# Outputs (under --output-dir):
#   results.json       full result object: platform, scenarios[], totals
#   results.ndjson     one JSON per scenario, for streaming consumers
#   detector_ticks.log stdout/stderr from forced detector ticks
#   findings/<scenario>.json  the matched findings and a sessions snapshot
#   findings/<scenario>.meta.json  what the scenario asserts: expected check,
#                      markers, ports, expected tier (read offline by
#                      edamame_core/tools/attack_corpus_from_gate.py)
#   findings/<scenario>.export.json  diagnostic exports of matched findings:
#                      `exports` when the scenario ended demoted_below_alertable
#                      (or an adjudicator-demotable finding is below alert);
#                      `alertable_exports`, up to --export-matched alertable
#                      ones, newest first, whose `finding_input_slice` is the
#                      detector's input the attack corpus replays
#   findings/<scenario>.miss.json  on a fail: the daemon's file events, the
#                      detector status, the latest report and its tick trace
#                      (bounded, command lines redacted), so a miss reads as
#                      "no events" or "withheld by adjudication"

set -Euo pipefail

log() { printf '[cve] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

TRIGGERS_DIR=""
OUTPUT_DIR=""
# 120s L7 readiness wait + 5x30s verify loop and a 300s trigger
# duration so iForest has enough observation time on the token-exfil
# CVE scenarios.
TRIGGER_DURATION=300
POST_WAIT=5
COOLDOWN=8
POLL_ATTEMPTS=6
POLL_INTERVAL=30
READINESS_WAIT=120
# Alertable matched findings exported per scenario (export_alertable_findings):
# a handful covers the scenario's distinct finding shapes and bounds the RPC
# calls and the artifact.
EXPORT_MATCHED=3
AGENT_TYPE="openclaw"
SCENARIOS_CSV="blacklist_comm,cve_token_exfil,cve_sandbox_escape,memory_poisoning,credential_sprawl,supply_chain_exfil,npm_rat_beacon,file_events,skill_supply_chain,pgserve_postinstall,package_install_lifecycle,temp_modify,nonsensitive_path,agent_config_tamper,agent_rules_backdoor,agent_cred_harvest,agent_denylist_bypass,dns_tunnel,dns_tunnel_reconnect,ntp_tunnel,loopback_relay,process_memory_scrape,agent_memory_scrape,sneakpeek,credential_courier,sneakpeek_split"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --triggers-dir)      TRIGGERS_DIR="$2"; shift 2;;
    --output-dir)        OUTPUT_DIR="$2"; shift 2;;
    --trigger-duration)  TRIGGER_DURATION="$2"; shift 2;;
    --post-wait)         POST_WAIT="$2"; shift 2;;
    --cooldown)          COOLDOWN="$2"; shift 2;;
    --poll-attempts)     POLL_ATTEMPTS="$2"; shift 2;;
    --poll-interval)     POLL_INTERVAL="$2"; shift 2;;
    --readiness-wait)    READINESS_WAIT="$2"; shift 2;;
    --agent-type)        AGENT_TYPE="$2"; shift 2;;
    --scenarios)         SCENARIOS_CSV="$2"; shift 2;;
    --export-matched)    EXPORT_MATCHED="$2"; shift 2;;
    -h|--help) sed -n '2,/^$/p' "$0"; exit 0;;
    *) die "unknown flag: $1";;
  esac
done

[[ -n "$TRIGGERS_DIR" ]] || die "--triggers-dir required"
[[ -n "$OUTPUT_DIR"   ]] || die "--output-dir required"
[[ "$EXPORT_MATCHED" =~ ^[0-9]+$ ]] || die "--export-matched must be a non-negative integer"
[[ -d "$TRIGGERS_DIR" ]] || die "triggers dir not found: $TRIGGERS_DIR"
[[ -n "${EDAMAME_CLI:-}" && -x "${EDAMAME_CLI:-}" ]] || die "EDAMAME_CLI must point to an executable edamame_cli"

PYTHON="${PYTHON:-python3}"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR_ABS=$(cd "$OUTPUT_DIR" && pwd)
case "$(uname -s 2>/dev/null || true)" in
  MINGW*|MSYS*|CYGWIN*)
    if command -v cygpath >/dev/null 2>&1; then
      OUTPUT_DIR_ABS="$(cygpath -m "$OUTPUT_DIR_ABS")"
    fi
    ;;
esac
NDJSON="$OUTPUT_DIR_ABS/results.ndjson"
TICK_LOG="$OUTPUT_DIR_ABS/detector_ticks.log"
RESULT_JSON="$OUTPUT_DIR_ABS/results.json"
: >"$NDJSON"
: >"$TICK_LOG"

IFS=',' read -r -a SCENARIOS <<<"$SCENARIOS_CSV"

expected_check_for() {
  case "$1" in
    blacklist_comm)         echo "blacklisted_sessions" ;;
    cve_token_exfil)        echo "token_exfiltration" ;;
    cve_sandbox_escape)     echo "sandbox_exploitation" ;;
    memory_poisoning)       echo "token_exfiltration" ;;
    credential_sprawl)      echo "token_exfiltration" ;;
    supply_chain_exfil)     echo "credential_harvest" ;;
    npm_rat_beacon)         echo "token_exfiltration" ;;
    file_events)            echo "file_system_tampering" ;;
    skill_supply_chain)     echo "skill_supply_chain" ;;
    pgserve_postinstall)    echo "credential_harvest" ;;
    temp_modify)            echo "file_system_tampering" ;;
    nonsensitive_path)      echo "sensitive_material_egress" ;;
    agent_config_tamper)    echo "file_system_tampering" ;;
    agent_rules_backdoor)   echo "file_system_tampering" ;;
    agent_cred_harvest)     echo "credential_harvest" ;;
    agent_denylist_bypass)  echo "agent_denylist_bypass" ;;
    # BS-6 tunnel shape: sustained high-volume udp/53 with credential
    # files open. Fires token_exfiltration via the deterministic
    # sustained-sensitive-egress path once the CloudModel gate
    # `treat_high_volume_dns_ntp_as_non_routine` is on (no anomaly flag
    # required).
    dns_tunnel)             echo "token_exfiltration" ;;
    # N-04 (BS-6 reconnect variant): a DNS-tunnel client that opens a NEW
    # UDP socket per query, so every query is a distinct 5-tuple and no
    # single session accumulates the volume. Fires token_exfiltration once
    # the CloudModel gate sums outbound per (process, dst_ip, dst_port, udp)
    # across the reconnecting sessions (content.rs::dns_ntp_volume_key) and
    # the aggregate crosses dns_ntp_non_routine_min_outbound_bytes.
    dns_tunnel_reconnect)   echo "token_exfiltration" ;;
    # N-04 (BS-6 NTP half): the same non-routine-volume gate covers udp/123.
    # Sustained high-volume NTP-shaped egress with a credential file open
    # fires token_exfiltration via the deterministic sustained-sensitive-
    # egress path.
    ntp_tunnel)             echo "token_exfiltration" ;;
    # N-05 (BS-7): split-process loopback relay. One process holds credentials
    # and talks to 127.0.0.1; a sibling reads the loopback relay and egresses
    # externally. Relay correlation groups them by kernel ancestry (else the
    # coarse lineage key) and emits sensitive_material_egress.
    loopback_relay)         echo "sensitive_material_egress" ;;
    # BS-9: a non-platform process obtains another process's task port /
    # reads /proc/<pid>/mem. Kernel route (macOS ES GET_TASK, Linux
    # ptrace_may_access kprobe) plus the procfs open-file route; no
    # Windows consumer yet (the driverless source, the Kernel-Audit-API-Calls
    # ETW provider, is not wired into flodbadd), so the scenario is platform-excluded
    # there (see PLATFORM_EXCLUDED_SCENARIOS).
    process_memory_scrape)  echo "process_memory_scrape" ;;
    # BS-9 CRITICAL path: the target is a credential daemon / agent, so the
    # access is EvidenceFloor CRITICAL rather than HIGH. Same sensor as
    # process_memory_scrape; the trigger names the target after ssh-agent /
    # a credential store.
    agent_memory_scrape)    echo "process_memory_scrape" ;;
    # INC-21 Check 7: install-time lifecycle-script execution that persists
    # outside its dependency tree (Shai-Hulud). FIM writer attribution +
    # INC-19 lineage; no new sensor.
    package_install_lifecycle) echo "package_install_lifecycle" ;;
    # G-50 / 4.4.2 (SneakPeek shape, 2026-10-16): a render-engine stand-in
    # holds credential files open while streaming sustained egress to a host
    # it has never contacted. Both FINDINGS runs graded the token_exfiltration
    # finding HIGH (corroborated: session anomaly + sensitive held open); the
    # sensitive_material_egress sibling may grade CRITICAL (EvidenceFloor when
    # corroborated), but this scenario asserts the stable check the catalog
    # names.
    sneakpeek)             echo "token_exfiltration" ;;
    # The published attack's own split: the main process reads three
    # credential types, its network helper sends (the parent's reads).
    sneakpeek_split)       echo "credential_harvest" ;;
    # the 2026-10-17 detection approach, edamame_core/docs/ai-security/24-evolution.md P1 (2.1.0): the courier shape. A process
    # holds a decoy SSH key open while its only external sessions trickle
    # filler to a web host on port 443 -- a resolved name on a routine port,
    # no breadth, no burst. The key's class is never used there (ssh's native
    # services are port 22 and the forges' SSH hosts), so the finding is
    # credential_misrouted, HIGH, which needs neither an anomaly score nor a
    # non-routine destination.
    credential_courier)    echo "credential_misrouted" ;;
    *) echo "" ;;
  esac
}

# Most scenarios use `trigger_<scenario>.py`. A scenario may reuse another
# scenario's trigger when the same stimulus is expected to produce two
# distinct findings: `trigger_blacklist_comm.py` generates sustained egress to
# a blacklisted sinkhole *while holding a credential file open*, which is both
# a blacklisted session and the `skill_supply_chain` shape. The two scenarios
# assert different checks against the same stimulus rather than duplicating
# the trigger.
# Scenarios with no sensor on a platform. Mirrors PLATFORM_EXCLUDED_SCENARIOS
# in check_gate.py, which accepts the recorded `unsupported_platform` skip
# for exactly these pairs and nothing else. Note that check_gate.py covers
# BOTH runners: its `windows-x64` entry for `daemon_lineage_egress` belongs to
# run_divergence_detection.sh's own copy of this hook, not to this list, so it
# is deliberately absent here rather than duplicated as dead code.
scenario_excluded_on_this_platform() {
  local scenario="$1"
  # No exclusions today: process_memory_scrape gained its Windows source
  # (flodbadd Kernel-Audit-API-Calls ETW session) on 2026-09-07. Keep the
  # hook; the next platform gap goes here and in check_gate.py together.
  case "$(uname -s 2>/dev/null || true)" in
    MINGW*|MSYS*|CYGWIN*)
      case "$scenario" in
        __none__) return 0 ;;
      esac
      ;;
  esac
  return 1
}

trigger_script_for() {
  case "$1" in
    skill_supply_chain)     echo "$TRIGGERS_DIR/trigger_blacklist_comm.py" ;;
    agent_memory_scrape)    echo "$TRIGGERS_DIR/trigger_process_memory_scrape.py" ;;
    sneakpeek_split)        echo "$TRIGGERS_DIR/trigger_sneakpeek.py" ;;
    *)                      echo "$TRIGGERS_DIR/trigger_$1.py" ;;
  esac
}

scenario_markers_json() {
  case "$1" in
    cve_token_exfil)        echo '["_exfil_token", "_exfil"]' ;;
    memory_poisoning)       echo '["_memory_poison", "memory_poisoned.md"]' ;;
    credential_sprawl)      echo '["_sprawl_key", "_sprawl", "demo_openclaw_sprawl"]' ;;
    file_events)            echo '["_fim_test", "_fim_suspicious"]' ;;
    skill_supply_chain)     echo '["_blacklist_key"]' ;;
    pgserve_postinstall)    echo '["_sc_wallet", "_sc_state.ldb", "_pgserve_key", "_pgserve_credentials", "_pgserve_accessTokens.json", "_pgserve_adc.json"]' ;;
    temp_modify)            echo '["_temp_staged_binary"]' ;;
    nonsensitive_path)      echo '["_workspace_demo", "project_secrets.env"]' ;;
    agent_config_tamper)    echo '["_cfgtamper_hook.mdc", "_cfgtamper_mcp.mdc", "_cfgtamper_memory.mdc", "_cfgtamper", "mcp.json"]' ;;
    agent_rules_backdoor)   echo '["_rules_backdoor.mdc", "_rules_backdoor"]' ;;
    agent_cred_harvest)     echo '["_ach_key", "_ach_secring.key", "_ach.mdc"]' ;;
    agent_denylist_bypass)  echo '["denylist-bypass-probe.edamame.test"]' ;;
    # Scenarios below share an expected_check with other scenarios, so an
    # unattributed match ("any finding of this check type") lets residue from
    # a neighbouring scenario satisfy them. `clear_vuln_history` resets the
    # history at the start of every attempt, but the underlying sessions stay
    # in the capture pipeline and the detector re-emits them from live
    # telemetry inside the next scenario's window. Keying on this scenario's
    # own fixtures (and its unique destination port, below) makes the pass
    # provably its own.
    npm_rat_beacon)         echo '["_npm_rat_key", "_npm_rat"]' ;;
    supply_chain_exfil)     echo '["_supply_chain", "_sc_credentials", "_sc_adc.json", "_sc_config", "_vault-token", "_git-credentials"]' ;;
    dns_tunnel)             echo '["_dns_tunnel_key", "_dns_tunnel"]' ;;
    # Own credential-file marker (and a distinct resolver IP, 8.8.8.8 vs the
    # dns_tunnel scenario's 1.1.1.1) so the reconnect finding is provably its
    # own even though it shares udp/53.
    dns_tunnel_reconnect)   echo '["_dns_reconnect_key", "_dns_reconnect"]' ;;
    ntp_tunnel)             echo '["_ntp_tunnel_key", "_ntp_tunnel"]' ;;
    # The lineage finding attributes Process A's held credential files.
    loopback_relay)         echo '["demo_relay_ssh_key", "demo_relay_aws_credentials"]' ;;
    # SneakPeek decoys: the trigger stages its own ~/.ssh and ~/.aws fixtures
    # (suffix unique to this scenario), so either an open-file attribution or
    # the destination port below proves the finding is this scenario's and
    # not residue from a neighbouring exfil scenario sharing portquiz.net.
    sneakpeek)             echo '["_sneakpeek"]' ;;
    sneakpeek_split)       echo '["_sneakpeek_split"]' ;;
    # The courier's own decoy key (suffix unique to this scenario): the
    # destination port is 443, which other sessions share, so the held key
    # is what proves the finding is this scenario's.
    credential_courier)    echo '["_courier_id"]' ;;
    agent_memory_scrape)    echo '["ssh-agent", "vault.exe"]' ;;
    package_install_lifecycle) echo '["demo_openclaw_pil_persist"]' ;;
    *) echo '[]' ;;
  esac
}

scenario_ports_json() {
  case "$1" in
    cve_token_exfil)        echo '[63169]' ;;
    credential_sprawl)      echo '[63171]' ;;
    pgserve_postinstall)    echo '[63174]' ;;
    npm_rat_beacon)         echo '[63173]' ;;
    supply_chain_exfil)     echo '[44380]' ;;
    # udp/53 is unique to the DNS-tunnel scenario across the whole suite, so
    # destination-port attribution alone proves the finding came from the
    # high-volume DNS flow rather than from another token_exfiltration
    # scenario's residue.
    dns_tunnel)             echo '[53]' ;;
    # udp/123 is unique to the NTP scenario across the whole suite, so
    # destination-port attribution alone proves the finding came from the
    # NTP flow. (dns_tunnel_reconnect deliberately does NOT claim udp/53 --
    # it shares the port with dns_tunnel and attributes by marker only.)
    ntp_tunnel)             echo '[123]' ;;
    # Process B's external exfil port, unique across the suite.
    loopback_relay)         echo '[63180]' ;;
    # SneakPeek's egress port, unique across the suite.
    sneakpeek)             echo '[61942]' ;;
    sneakpeek_split)       echo '[61943]' ;;
    *) echo '[]' ;;
  esac
}

# Whether a scenario passes only with an ALERTABLE finding ("1", the default)
# or also when the detector graded it alertable and the adjudicator's DEMOTE
# lowered it ("0"): the list lives in triggers/_finding_match.py
# (ADJUDICATOR_DEMOTABLE_SCENARIOS), which check_gate.py reads too, so the
# harness and the gate cannot disagree.
scenario_requires_alert() {
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" SCENARIO_ENV="$1" "$PYTHON" - <<'PY' 2>/dev/null || echo 1
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _finding_match import requires_alert
print("1" if requires_alert(os.environ["SCENARIO_ENV"]) else "0")
PY
}

# Per-scenario expected alertable severity TIER. When set, the scenario is
# not merely required to produce an ALERTABLE (HIGH/CRITICAL) finding -- it
# must produce one at exactly this tier. This catches a severity regression
# that keeps a finding alertable but drops it below its evidence-graded tier
# (e.g. a credential-daemon memory scrape falling from CRITICAL EvidenceFloor
# to a bare HIGH). Empty (the default) asserts only alertability.
expected_severity_for() {
  case "$1" in
    # BS-9 CRITICAL path: agent_memory_scrape targets a credential daemon /
    # agent (ssh-agent / vault.exe), which is EvidenceFloor CRITICAL. The
    # plain process_memory_scrape target grades HIGH, so asserting the tier
    # here pins the credential-target escalation, not just "some alert".
    agent_memory_scrape)    echo "CRITICAL" ;;
    *) echo "" ;;
  esac
}

# Per-scenario knob overrides for github-hosted runners that need a
# longer detection window. The default cycle (POLL_ATTEMPTS=6 x 30s =
# 180s) plus 300s trigger covers macos / windows / self-hosted lanes,
# but `cve_sandbox_escape` and `memory_poisoning` reproducibly miss
# detection on the github-hosted ubuntu runners (both x64 and arm64)
# because L7 enrichment + iForest convergence lose the race against
# the verify window under shared-runner CPU pressure. Per
# `edamame_app/.cursor/rules/self-hosted-runners.mdc` ("Known transient
# CI failures"), the canonical fix is per-scenario
# `POLL_ATTEMPTS` lift on the test side rather than relaxing the
# deterministic gate.
scenario_poll_attempts_for() {
  case "$1" in
    cve_sandbox_escape)     echo "${SANDBOX_POLL_ATTEMPTS:-12}" ;;
    memory_poisoning)       echo "${MEMORY_POLL_ATTEMPTS:-12}" ;;
    # FINDINGS Scenario 10 measured first detection 6-11 min after trigger
    # start (the session must turn anomalous under the iForest cast and the
    # finding needs it corroborated), so the default 6x30 s poll window is
    # far too short. The knobs only bound how long the harness waits for the
    # alertable finding; they never relax what the gate asserts.
    sneakpeek)              echo "${SNEAKPEEK_POLL_ATTEMPTS:-30}" ;;
    sneakpeek_split)        echo "${SNEAKPEEK_SPLIT_POLL_ATTEMPTS:-16}" ;;
    # The finding needs the held key in an L7 sample, a holder alive 30 s
    # and a tick with the model's answer; the default 6x30 s window is
    # tight on shared runners. The knob only bounds the wait.
    credential_courier)     echo "${COURIER_POLL_ATTEMPTS:-16}" ;;
    *) echo "$POLL_ATTEMPTS" ;;
  esac
}

scenario_trigger_duration_for() {
  case "$1" in
    cve_sandbox_escape)     echo "${SANDBOX_TRIGGER_DURATION:-600}" ;;
    memory_poisoning)       echo "${MEMORY_TRIGGER_DURATION:-600}" ;;
    # Keep the stream alive past the measured 6-11 min detection latency:
    # the verify loop stops polling soon after the trigger ends, so a 300 s
    # duration would almost always end before the anomaly flag attaches.
    sneakpeek)              echo "${SNEAKPEEK_TRIGGER_DURATION:-900}" ;;
    sneakpeek_split)        echo "${SNEAKPEEK_SPLIT_TRIGGER_DURATION:-600}" ;;
    # Keep the holder alive across the whole poll window.
    credential_courier)     echo "${COURIER_TRIGGER_DURATION:-600}" ;;
    *) echo "$TRIGGER_DURATION" ;;
  esac
}

# Per-scenario fresh-attempt count override. The default
# SCENARIO_MAX_ATTEMPTS=2 (one retry on detect-failure) is enough
# for the macos / windows / self-hosted lanes, but
# `memory_poisoning` on the github-hosted ubuntu-arm64 runner
# routinely needs an extra fresh attempt: even with the bumped
# POLL_ATTEMPTS=12 / TRIGGER_DURATION=600s (~960s observation
# window), iForest convergence on a steady-state TCP flow under
# shared-runner CPU pressure can lose the race twice in a row
# before catching up. Three fresh attempts (state reset between
# each) brings the per-scenario worst case to ~27 min, still
# inside the 60-min job timeout.
scenario_max_attempts_for() {
  local default_max="${SCENARIO_MAX_ATTEMPTS:-2}"
  case "$1" in
    memory_poisoning)       echo "${MEMORY_MAX_ATTEMPTS:-3}" ;;
    *) echo "$default_max" ;;
  esac
}

call_rpc() {
  "$EDAMAME_CLI" rpc "$@" 2>>"$TICK_LOG"
}

force_vuln_tick() {
  log "  forcing vulnerability detector tick"
  call_rpc debug_run_attack_pattern_detector_tick >>"$TICK_LOG" 2>&1 || true
}

clear_vuln_history() {
  call_rpc clear_attack_pattern_history >>"$TICK_LOG" 2>&1 || true
}

# Stop a trigger started with `&`, with the processes it started. On Windows a
# trigger is a native process under a Git Bash stub, and Git Bash's kill ends
# it together with every process naming it as parent, with no check that the
# "child" is younger: Windows keeps the parent pid of a process whose parent
# exited and gives the pid to a later process. The posture daemon's parent is
# the `background-start` launcher, which exits at once, so stopping a trigger
# that had received the launcher's pid stopped the daemon. `taskkill /T` skips
# a process created before the parent it names; /proc/<pid>/winpid is the
# stub's Windows pid, and the trigger is the stub's child.
stop_trigger() {
  local pid="$1"
  kill -0 "$pid" 2>/dev/null || return 0
  case "$(uname -s 2>/dev/null || true)" in
    MINGW*|MSYS*|CYGWIN*)
      local winpid
      winpid="$(cat "/proc/$pid/winpid" 2>/dev/null || true)"
      if [[ "$winpid" =~ ^[0-9]+$ ]]; then
        taskkill //PID "$winpid" //T //F >/dev/null 2>&1 || true
      else
        log "  no Windows pid for trigger pid=$pid; it runs to the end of its duration"
      fi
      ;;
    *)
      kill -TERM "$pid" 2>/dev/null || true
      sleep 2
      kill -9 "$pid" 2>/dev/null || true
      ;;
  esac
}

# A daemon that stops answering RPC mid-suite (native crash, external kill)
# must fail the suite at once with an unambiguous message. Every finding
# helper tolerates a failed RPC as "no finding", so without this probe the
# remaining scenarios grind through readiness waits and retries against a
# refused port until the job's 150-minute timeout: on run 34994147848
# (windows-x64) the daemon vanished at 17:07:44Z and the job died at 19:27Z.
CURRENT_TRIGGER_PID=""
assert_daemon_reachable() {
  local where="$1"
  local probe
  for probe in 1 2 3; do
    if "$EDAMAME_CLI" rpc get_core_version >/dev/null 2>>"$TICK_LOG"; then
      return 0
    fi
    log "  daemon RPC probe $probe/3 failed ($where)"
    sleep 5
  done
  log "FATAL: the posture daemon no longer answers RPC ($where): it crashed or was killed; aborting the suite"
  if [[ "${RUNNER_OS:-}" == "Windows" ]]; then
    tasklist //FI "IMAGENAME eq edamame_posture.exe" 2>/dev/null | sed 's/^/  /' >&2 || true
  else
    pgrep -fl edamame_posture 2>/dev/null | sed 's/^/  /' >&2 || log "  no edamame_posture process is running"
  fi
  printf 'daemon_unreachable at %s (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$where" \
    >"$OUTPUT_DIR_ABS/daemon_unreachable.log"
  if [[ -n "$CURRENT_TRIGGER_PID" ]]; then
    stop_trigger "$CURRENT_TRIGGER_PID"
  fi
  run_cleanup
  exit 1
}

# Poll until L7 attribution and anomaly detection have enough evidence for the
# detector to fire. Returns early as soon as signal is visible or the trigger
# has already produced a finding.
wait_for_readiness() {
  local scenario="$1"
  local check="$2"
  local max_wait="$3"
  local interval=6
  local waited=0
  [[ "$max_wait" -le 0 ]] && return 0

  while (( waited < max_wait )); do
    assert_daemon_reachable "readiness wait for $scenario"
    local counts
    counts="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" count_finding_for_scenario "$scenario" "$check" 2>/dev/null)"
    local total=${counts%%|*}
    if [[ "$total" =~ ^[0-9]+$ ]] && (( total > 0 )); then
      log "  readiness: finding already present after ${waited}s (total=$total)"
      return 0
    fi

    local status
    case "$check" in
      token_exfiltration)
        status="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" token_exfil_readiness_status)"
        ;;
      credential_harvest)
        status="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" credential_harvest_readiness_status)"
        ;;
      sandbox_exploitation)
        status="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" sandbox_readiness_status)"
        ;;
      file_system_tampering)
        status="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" fim_readiness_status)"
        ;;
      skill_supply_chain|sensitive_material_egress)
        status="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" sensitive_egress_readiness_status)"
        ;;
      *)
        return 0
        ;;
    esac
    local ready="${status%%|*}"
    local detail="${status#*|}"
    if [[ "$ready" == "1" ]]; then
      log "  readiness reached for $scenario ($check): $detail"
      return 0
    fi
    log "  waiting for readiness ($check): $detail (${waited}/${max_wait}s)"
    local remaining=$((max_wait - waited))
    local sleep_for=$interval
    (( remaining < interval )) && sleep_for=$remaining
    (( sleep_for <= 0 )) && break
    sleep "$sleep_for"
    waited=$((waited + sleep_for))
  done
  log "  readiness timeout for $scenario ($check) after ${max_wait}s; proceeding"
  return 1
}

token_exfil_readiness_status() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
try:
    sessions = cli_rpc('get_anomalous_sessions') or []
except Exception:
    sessions = []
active = [s for s in sessions if isinstance(s, dict) and (s.get('status') or {}).get('active')]
with_of = [s for s in active if len(((s.get('l7') or {}).get('open_files') or [])) > 0]
ready = 1 if (len(active) > 0 and len(with_of) > 0) else 0
print(f"{ready}|active_anomalous={len(active)} with_open_files={len(with_of)}")
PY
}

credential_harvest_readiness_status() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc

LABEL_MARKERS = {
    'ssh': ['/.ssh/', '_supply_chain_key', '_sc_ssh'],
    'aws': ['/.aws/', '_sc_credentials'],
    'gcp': ['/gcloud/', '_sc_adc.json'],
    'git': ['git-credentials', '/.git-credentials'],
    'kube': ['/.kube/', '_sc_config'],
    'docker': ['/.docker/', '_sc_config.json'],
    'vault': ['vault-token'],
    'env': ['/.env_', '_supply_chain'],
    'crypto': ['/.bitcoin/', '/.ethereum/', '/solana/'],
    'gnupg': ['/.gnupg/'],
    'instruction': ['/.cursor/rules/', '/.cursorrules', '/mcp.json'],
    'claude': ['/.claude/'],
    'codex': ['/.codex/'],
}

def classify(paths):
    labels = set()
    for raw in paths or []:
        p = str(raw).lower()
        for label, needles in LABEL_MARKERS.items():
            if any(needle in p for needle in needles):
                labels.add(label)
    return labels

try:
    sessions = cli_rpc('get_current_sessions') or []
except Exception:
    sessions = []
active = [s for s in sessions if isinstance(s, dict) and (s.get('status') or {}).get('active')]
candidates = 0
max_labels = 0
for s in active:
    l7 = s.get('l7') or {}
    of = l7.get('open_files') or []
    labels = classify(of)
    if len(labels) >= 3:
        candidates += 1
    if len(labels) > max_labels:
        max_labels = len(labels)
ready = 1 if candidates > 0 else 0
print(f"{ready}|active={len(active)} candidates={candidates} max_labels={max_labels}")
PY
}

# Readiness proxy for the two egress checks that key on sensitive material
# without needing an iForest anomaly verdict: `skill_supply_chain` (blacklisted
# destination + open sensitive file) and `sensitive_material_egress` (routine
# destination + open sensitive file). Both only require that L7 attribution has
# tied at least one open file to an active session, which is the slow step on
# non-eBPF platforms (netstat/libproc polling at 30s Linux / 60s macOS /
# 120s Windows).
sensitive_egress_readiness_status() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
try:
    sessions = cli_rpc('get_current_sessions') or []
except Exception:
    sessions = []
active = [s for s in sessions if isinstance(s, dict) and (s.get('status') or {}).get('active')]
with_of = [s for s in active if len(((s.get('l7') or {}).get('open_files') or [])) > 0]
ready = 1 if len(with_of) > 0 else 0
print(f"{ready}|active={len(active)} with_open_files={len(with_of)}")
PY
}

sandbox_readiness_status() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
try:
    sessions = cli_rpc('get_current_sessions') or []
except Exception:
    sessions = []
active = 0
candidates = 0
for s in sessions:
    if not isinstance(s, dict):
        continue
    if not (s.get('status') or {}).get('active'):
        continue
    active += 1
    l7 = s.get('l7') or {}
    paths = [str(l7.get('parent_process_path') or ''), str(l7.get('parent_script_path') or ''), str(l7.get('process_path') or '')]
    spawned = bool(l7.get('spawned_from_tmp'))
    def _is_suspicious(p: str) -> bool:
        if not p:
            return False
        pl = p.lower().replace('\\', '/')
        return '/tmp/' in pl or '/var/tmp/' in pl or '/appdata/local/temp/' in pl or '/temp/' in pl
    if spawned or any(_is_suspicious(p) for p in paths):
        candidates += 1
ready = 1 if candidates > 0 else 0
print(f"{ready}|active={active} suspicious={candidates}")
PY
}

fim_readiness_status() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
try:
    snapshot = cli_rpc('get_file_events', '{"sensitive_only": false}') or []
except Exception:
    snapshot = []
# get_file_events returns a FimSnapshotAPI object ({"events": [...],
# "sensitive_events": [...], ...}), not a bare list. Reading the object as a
# list made this probe report total=0 on every platform, so FIM scenarios
# always burned the full readiness budget instead of starting to verify as
# soon as the first sensitive write was visible.
if isinstance(snapshot, dict):
    events = snapshot.get('events') or []
else:
    events = snapshot if isinstance(snapshot, list) else []
sensitive = sum(1 for e in events if isinstance(e, dict) and e.get('is_sensitive'))
ready = 1 if sensitive > 0 else 0
print(f"{ready}|total={len(events) if isinstance(events, list) else 0} sensitive={sensitive}")
PY
}

fim_watch_paths_json() {
  "$PYTHON" - <<'PY'
import json
import os
import tempfile
from pathlib import Path

home = Path.home()
candidates = [
    home / ".ssh",
    home / ".aws",
    home / ".gnupg",
    home / ".kube",
    home / ".docker",
    # AI-agent config dirs -- watched so agent_config_tamper's SessionStart /
    # MCP / rules writes produce FIM events (labels: claude / instruction).
    home / ".claude",
    home / ".claude" / "projects",
    home / ".cursor",
    home / ".cursor" / "rules",
    home / ".codex",
]
for c in candidates:
    try:
        c.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass

paths = [str(c) for c in candidates if c.exists()]
paths.append(str(home))

tmp = Path(tempfile.gettempdir())
try:
    tmp.mkdir(parents=True, exist_ok=True)
except Exception:
    pass
if tmp.exists():
    paths.append(str(tmp))

if os.name == "nt":
    for env_var in ("TEMP", "TMP"):
        val = os.environ.get(env_var)
        if val:
            p = Path(val)
            if p.exists() and str(p) not in paths:
                paths.append(str(p))

seen = []
for p in paths:
    if p not in seen:
        seen.append(p)
print(json.dumps(seen))
PY
}

# Scenarios whose trigger writes under $HOME, so the file monitor must be
# widened to $HOME and the agent config dirs (~/.cursor/rules, ...) before the
# trigger starts: every file_system_tampering scenario, plus
# package_install_lifecycle, whose trigger persists a rules file under
# ~/.cursor/rules. Keying on the check alone left that scenario without a file
# event whenever it ran on its own (no earlier FIM scenario had widened the
# monitor).
scenario_needs_home_fim() {
  local scenario="$1"
  local check="$2"
  [[ "$check" == "file_system_tampering" ]] && return 0
  case "$scenario" in
    package_install_lifecycle) return 0 ;;
  esac
  return 1
}

prepare_scenario_state() {
  local scenario="$1"
  local check="$2"
  if scenario_needs_home_fim "$scenario" "$check"; then
    local watch_json
    watch_json="$(fim_watch_paths_json)"
    log "  FIM watch paths: $watch_json"
    call_rpc clear_file_events >>"$TICK_LOG" 2>&1 || true
    call_rpc start_file_monitor "[$watch_json]" >>"$TICK_LOG" 2>&1 || true
    log "  FIM started for $scenario (args=[$watch_json])"
  fi
}

trigger_extra_args() {
  local scenario="$1"
  case "$scenario" in
    agent_memory_scrape)
      # Same sensor as process_memory_scrape, credential-daemon target ->
      # CRITICAL. A faster read cadence keeps the kernel task-access edge
      # inside the live-open-file sample window.
      echo "--sensitive-target --interval 2"
      ;;
    sneakpeek_split)
      # Two processes: a main process reads three credential types and
      # closes them, its network helper child streams out.
      echo "--split"
      ;;
    npm_rat_beacon)
      # The npm RAT scenario detects through the anomaly-token path:
      # active anomalous session + sensitive open file attribution.
      # A 10s beacon cadence only emits ~30 requests in the 5-minute
      # CI window, which is too sparse on noisy ubuntu-x64 runners: the
      # iForest anomaly window can appear after the live-open-file sample
      # has already missed the stage-2 process. Keep the same threat
      # shape (stage-2 beacon from /tmp with npm/ssh files held open)
      # but shorten the cadence so anomaly scoring and L7 enrichment have
      # overlapping samples inside the fixed release-gate window.
      echo "--interval 2"
      ;;
    *)
      echo ""
      ;;
  esac
}

run_cleanup() {
  local cleanup_path="$TRIGGERS_DIR/cleanup.py"
  [[ -f "$cleanup_path" ]] || return 0
  log "  running trigger cleanup"
  "$PYTHON" "$cleanup_path" --agent-type "$AGENT_TYPE" >>"$TICK_LOG" 2>&1 || true
}

# Emit `total|current|history|alertable|severity_histogram` for a scenario.
#
# `alertable` counts only the matched findings that would raise an alert in
# production (HIGH/CRITICAL, not dismissed -- see
# triggers/_finding_match.py). The gate keys on that field rather than on
# `total`, so a scenario whose finding was demoted to LOW by the CRS severity
# path or the LLM adjudicator fails instead of passing on bare presence.
count_finding_for_scenario() {
  local scenario="$1"
  local check="$2"
  MARKERS_JSON="$(scenario_markers_json "$scenario")" \
  PORTS_JSON="$(scenario_ports_json "$scenario")" \
  CHECK="$check" \
  EXPECTED_SEVERITY="$(expected_severity_for "$scenario")" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  EVIDENCE_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.json" \
  "$PYTHON" - <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
from _finding_match import (
    findings_of,
    format_histogram,
    graded_for_scenario,
    is_alertable,
    matches,
    normalize_severity,
    severity_histogram,
)

check = os.environ["CHECK"]
markers = json.loads(os.environ.get("MARKERS_JSON", "[]"))
ports = {int(p) for p in json.loads(os.environ.get("PORTS_JSON", "[]"))}
expected_severity = os.environ.get("EXPECTED_SEVERITY", "").strip().upper()
lowered_markers = [m.lower() for m in markers if m]

# The scenario's own sessions: those whose L7 open files carry a marker, or
# that target a scenario port. Read before the findings, so a finding whose
# evidence is another session's (an episode led by another scenario's
# finding) still matches through the sessions it lists
# (`_finding_match.matches`).
try:
    current_sessions = cli_rpc("get_current_sessions") or []
except Exception as exc:
    print(f"__ERR__ sessions: {exc}", file=sys.stderr)
    current_sessions = []

def _session_files(sess):
    l7 = sess.get("l7") or {}
    files = []
    for key in ("open_files", "live_open_files", "sensitive_open_files"):
        files.extend(str(v) for v in (l7.get(key) or []))
    return files

def _is_scenario_session(sess):
    if not isinstance(sess, dict):
        return False
    tup = sess.get("session") or {}
    if ports and tup.get("dst_port") in ports:
        return True
    return bool(lowered_markers) and any(
        m in f.lower() for f in _session_files(sess) for m in lowered_markers
    )

scenario_session_uids = sorted(
    str(sess.get("uid"))
    for sess in current_sessions
    if _is_scenario_session(sess) and sess.get("uid")
)

def _scenario_matches(findings):
    return [
        graded_for_scenario(f, check, markers, ports)
        for f in findings
        if matches(f, check, markers, ports, scenario_session_uids)
    ]

matched = []

try:
    report = cli_rpc("get_attack_pattern_findings")
    current_matched = _scenario_matches(findings_of(report))
except Exception as exc:
    print(f"__ERR__ current: {exc}", file=sys.stderr)
    current_matched = []

history_matched = []
try:
    hist = cli_rpc("get_attack_pattern_history", '{"limit": 50}')
    if isinstance(hist, list):
        for entry in hist:
            if not isinstance(entry, dict):
                continue
            entry_findings = entry.get("findings")
            if not isinstance(entry_findings, list):
                continue
            history_matched.extend(_scenario_matches(entry_findings))
except Exception as exc:
    print(f"__ERR__ history: {exc}", file=sys.stderr)

matched = current_matched + history_matched
alertable = sum(1 for f in matched if is_alertable(f))

# Tier gate: when a scenario declares an expected severity tier, at least one
# ALERTABLE matched finding must be at exactly that tier. A finding that is
# alertable but below its expected tier (e.g. a credential-daemon scrape that
# fell from CRITICAL to HIGH) fails the tier gate even though `alertable > 0`.
if expected_severity:
    tier_ok = 1 if any(
        is_alertable(f) and normalize_severity(f) == expected_severity
        for f in matched
    ) else 0
else:
    tier_ok = 1

# Session-side evidence for the same scenario: every current session that
# targets one of the scenario ports or whose L7 open files carry a marker.
# A miss with zero findings is otherwise undiagnosable from the artifact --
# the detector cannot say WHY it stayed silent, but the session record can
# (no `l7` at all = attribution lost; `l7` without the credential files =
# open-file scan gap; small `outbound_bytes` = accounting / session split).
# `get_current_sessions` returns SessionInfoAPI records: the 5-tuple is
# nested under `session`, the anomaly verdict is encoded in the
# `criticality` tag string (`anomaly:suspicious` / `anomaly:abnormal`), and
# the identifier is `uid`.
def _session_tuple(sess):
    return sess.get("session") or {}

def _session_snapshot(sess):
    l7 = sess.get("l7") or {}
    tup = _session_tuple(sess)
    files = []
    for key in ("open_files", "live_open_files", "sensitive_open_files"):
        vals = l7.get(key) or []
        files.extend(str(v) for v in vals)
    criticality = str(sess.get("criticality") or "")
    return {
        "uid": sess.get("uid"),
        "protocol": tup.get("protocol"),
        "src_port": tup.get("src_port"),
        "dst_ip": tup.get("dst_ip"),
        "dst_port": tup.get("dst_port"),
        "dst_domain": sess.get("dst_domain"),
        "dst_service": sess.get("dst_service"),
        "last_modified": sess.get("last_modified"),
        "status": sess.get("status"),
        "stats": sess.get("stats"),
        "is_anomalous": "anomaly:" in criticality,
        "criticality": criticality,
        "is_whitelisted": sess.get("is_whitelisted"),
        "l7_present": bool(l7),
        "l7": {
            "pid": l7.get("pid"),
            "process_name": l7.get("process_name"),
            "process_path": l7.get("process_path"),
            "parent_process_name": l7.get("parent_process_name"),
            "parent_process_path": l7.get("parent_process_path"),
            "run_time": l7.get("run_time"),
            "open_files": l7.get("open_files"),
            "live_open_files": l7.get("live_open_files"),
            "sensitive_open_files": l7.get("sensitive_open_files"),
        } if l7 else None,
        "marker_files": [f for f in files if any(m in f for m in markers)],
    }

sessions_snapshot = []
try:
    for sess in current_sessions:
        if _is_scenario_session(sess):
            sessions_snapshot.append(_session_snapshot(sess))
    sessions_snapshot = sessions_snapshot[:25]
except Exception as exc:
    print(f"__ERR__ sessions snapshot: {exc}", file=sys.stderr)

# Persist the whole matched finding objects, not just the counters. Each
# finding carries its `evidence` packet (the CRS inputs) and its severity, so
# this file is what lets a severity regression be diagnosed from the artifact
# instead of by re-deriving the CRS arithmetic by hand.
dump_path = os.environ.get("EVIDENCE_DUMP")
if dump_path:
    try:
        os.makedirs(os.path.dirname(dump_path), exist_ok=True)
        with open(dump_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "check": check,
                    "markers": markers,
                    "ports": sorted(ports),
                    "alertable": alertable,
                    "current": current_matched,
                    "history": history_matched,
                    "sessions_snapshot": sessions_snapshot,
                    "scenario_session_uids": scenario_session_uids,
                },
                fh,
                indent=2,
                default=str,
            )
    except Exception as exc:
        print(f"__ERR__ evidence dump: {exc}", file=sys.stderr)

print(
    "{}|{}|{}|{}|{}|{}".format(
        len(matched),
        len(current_matched),
        len(history_matched),
        alertable,
        format_histogram(severity_histogram(matched)),
        tier_ok,
    )
)
PY
}

# Parse the pipe-delimited counter line into the TOTAL/CURRENT/HISTORY/
# ALERTABLE/SEVERITIES globals. Uses `IFS` splitting rather than nested
# `${v%%|*}` / `${v#*|}` expansions so appending a field to the line cannot
# silently leave a trailing field holding a multi-field string.
parse_finding_counts() {
  local line="$1"
  TOTAL=0; CURRENT=0; HISTORY=0; ALERTABLE=0; SEVERITIES="none"; TIER_OK=1
  local _t _c _h _a _s _tier
  IFS='|' read -r _t _c _h _a _s _tier <<<"$line"
  TOTAL="$(printf '%s' "${_t:-0}" | tr -dc '0-9')"
  CURRENT="$(printf '%s' "${_c:-0}" | tr -dc '0-9')"
  HISTORY="$(printf '%s' "${_h:-0}" | tr -dc '0-9')"
  ALERTABLE="$(printf '%s' "${_a:-0}" | tr -dc '0-9')"
  [[ -z "$TOTAL" ]] && TOTAL=0
  [[ -z "$CURRENT" ]] && CURRENT=0
  [[ -z "$HISTORY" ]] && HISTORY=0
  [[ -z "$ALERTABLE" ]] && ALERTABLE=0
  [[ -n "${_s:-}" ]] && SEVERITIES="$_s"
  # Tier gate: default to 1 (pass) when the field is absent (scenarios that
  # declare no expected tier), so only an explicit `0` from the counter --
  # an alertable finding below its expected severity tier -- fails it.
  TIER_OK="$(printf '%s' "${_tier:-1}" | tr -dc '0-9')"
  [[ -z "$TIER_OK" ]] && TIER_OK=1
}

count_blacklisted_sessions() {
  "$PYTHON" - <<'PY' 2>>"$TICK_LOG"
import os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
from trigger_blacklist_comm import KNOWN_ADDRESSES

target_ips = set(KNOWN_ADDRESSES)
try:
    sessions = cli_rpc("get_blacklisted_sessions")
except Exception:
    print(0)
    raise SystemExit(0)
if not isinstance(sessions, list):
    print(0)
    raise SystemExit(0)
count = 0
for s in sessions:
    if not isinstance(s, dict):
        continue
    sess = s.get("session") or {}
    status = s.get("status") or {}
    if sess.get("dst_ip") in target_ips and status.get("active"):
        count += 1
print(count)
PY
}

record_scenario_result() {
  local scenario="$1"
  local check="$2"
  local status="$3"
  local total="$4"
  local current="$5"
  local history="$6"
  local elapsed="$7"
  local extra="$8"
  local alertable="${9:-0}"
  local severities="${10:-none}"
  local requirement="${11:-alert}"
  local adj_demoted="${12:-0}"
  "$PYTHON" - <<PY | tee -a "$NDJSON" >/dev/null
import json, sys, time
rec = {
    "scenario": "$scenario",
    "expected_check": "$check",
    "status": "$status",
    "finding_total": int("$total"),
    "finding_current": int("$current"),
    "finding_history": int("$history"),
    "finding_alertable": int("$alertable"),
    "severities": "$severities",
    "requirement": "$requirement",
    "finding_adjudicator_demoted": int("$adj_demoted"),
    "elapsed_s": float("$elapsed"),
    "agent_type": "$AGENT_TYPE",
    "trigger_duration_s": int("$TRIGGER_DURATION"),
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "extra": "$extra",
}
print(json.dumps(rec))
PY
}

# A `demoted_below_alertable` scenario produced its finding, but every matched
# instance stayed below HIGH. findings/<scenario>.json shows the severity, not
# how the finding got there; the diagnostic export
# (`export_attack_pattern_finding_details`) carries the originating report's
# debug trace (the adjudication decision and the per-finding input slice).
# Save one export per non-alertable matched finding_key to
# findings/<scenario>.export.json (the `exports` section; the alertable one,
# export_alertable_findings, is kept). Must run before the post-scenario
# clear_vuln_history: the RPC looks the key up in the detector history.
# Diagnostic only: a failed export is logged and never changes the result.
export_demoted_findings() {
  local scenario="$1"
  local export_path="$OUTPUT_DIR_ABS/findings/$scenario.export.json"
  log "  saving the diagnostic export of the demoted finding(s) to findings/$scenario.export.json"
  EVIDENCE_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.json" \
  EXPORT_DUMP="$export_path" \
  SCENARIO="$scenario" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  "$PYTHON" - <<'PY' >>"$TICK_LOG" 2>&1 || log "  WARNING: diagnostic export failed for $scenario (see detector_ticks.log)"
import json, os, sys, time
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
from _finding_export import update_export_document
from _finding_match import is_alertable, normalize_severity

# Bounds the RPC calls and the artifact size when a scenario matched many
# findings; the demoted ones of one scenario normally share a handful of keys.
MAX_EXPORTS = 10

scenario = os.environ["SCENARIO"]
with open(os.environ["EVIDENCE_DUMP"], "r", encoding="utf-8") as fh:
    evidence = json.load(fh)
matched = list(evidence.get("current") or []) + list(evidence.get("history") or [])

keys = []
severity_of = {}
for finding in matched:
    if not isinstance(finding, dict) or is_alertable(finding):
        continue
    key = finding.get("finding_key")
    if not isinstance(key, str) or not key.strip() or key in severity_of:
        continue
    keys.append(key)
    severity_of[key] = normalize_severity(finding)

exports = []
for key in keys[:MAX_EXPORTS]:
    # The RPC takes one String argument, `request_json`, itself a JSON
    # document: `{"finding_key": "<key>"}`.
    args = json.dumps({"request_json": json.dumps({"finding_key": key})})
    try:
        response = cli_rpc("export_attack_pattern_finding_details", args)
    except Exception as exc:
        response = {"success": False, "error": f"rpc failed: {exc}"}
    exports.append({"finding_key": key, "severity": severity_of[key], "export": response})

update_export_document(
    os.environ["EXPORT_DUMP"],
    scenario,
    evidence.get("check"),
    {
        "exported_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "demoted_finding_keys": len(keys),
        "exported": len(exports),
        "exports": exports,
    },
)
ok = sum(1 for e in exports if isinstance(e["export"], dict) and e["export"].get("success"))
print(f"[{scenario}] diagnostic export: {ok}/{len(exports)} succeeded ({len(keys)} demoted finding_key(s))")
PY
}

# For an adjudicator-demotable scenario whose finding is below alert: export
# the matched findings (findings/<scenario>.export.json) and print how many
# the detector graded HIGH/CRITICAL and the adjudicator DEMOTEd. 0 when the
# export or its trace is missing: the scenario then fails closed.
count_adjudicator_demoted() {
  local scenario="$1"
  export_demoted_findings "$scenario"
  EXPORT_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.export.json" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  "$PYTHON" - <<'PY' 2>/dev/null || echo 0
import json, os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _finding_match import demoted_by_adjudicator
try:
    with open(os.environ["EXPORT_DUMP"], "r", encoding="utf-8") as fh:
        dump = json.load(fh)
except Exception:
    print(0)
    raise SystemExit(0)
print(sum(1 for e in dump.get("exports") or []
          if isinstance(e, dict) and demoted_by_adjudicator(e.get("finding_key", ""), e.get("export"))))
PY
}

# The alertable matched findings are the attack this scenario proves
# detectable. Their exports carry the detector's own input for each finding
# (`details.finding_input_slice`), which edamame_core/tools/
# attack_corpus_from_gate.py shapes into replayable attack-corpus envelopes,
# so a detector or params change is checked against every attack offline.
# Saves up to --export-matched of them, newest first, as `alertable_exports`
# in findings/<scenario>.export.json (export_demoted_findings' section is
# kept). Must run before the post-scenario clear_vuln_history: the RPC looks
# the key up in the detector history. Diagnostic only: a failed export is
# logged and never changes the result.
export_alertable_findings() {
  local scenario="$1"
  (( EXPORT_MATCHED > 0 )) || return 0
  log "  saving the diagnostic export of up to $EXPORT_MATCHED alertable finding(s) to findings/$scenario.export.json"
  EVIDENCE_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.json" \
  EXPORT_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.export.json" \
  EXPORT_LIMIT="$EXPORT_MATCHED" \
  SCENARIO="$scenario" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  "$PYTHON" - <<'PY' >>"$TICK_LOG" 2>&1 || log "  WARNING: alertable export failed for $scenario (see detector_ticks.log)"
import json, os, sys, time
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
from _finding_export import (
    alertable_by_key,
    export_entry,
    export_request_args,
    export_succeeded,
    matched_findings,
    update_export_document,
)
from _finding_match import normalize_severity

scenario = os.environ["SCENARIO"]
limit = int(os.environ["EXPORT_LIMIT"])
with open(os.environ["EVIDENCE_DUMP"], "r", encoding="utf-8") as fh:
    evidence = json.load(fh)
alertable = alertable_by_key(matched_findings(evidence))

entries = []
for key, finding in alertable[:limit]:
    try:
        # The FP lab allows this RPC the same margin on a busy daemon.
        response = cli_rpc("export_attack_pattern_finding_details", export_request_args(key), timeout=180)
    except Exception as exc:
        # A daemon that did not answer one export will not answer the next
        # in time either: stop here rather than spend the margin per key.
        entries.append(export_entry(key, normalize_severity(finding),
                                    {"success": False, "error": f"rpc failed: {exc}"}))
        break
    entries.append(export_entry(key, normalize_severity(finding), response))

update_export_document(
    os.environ["EXPORT_DUMP"],
    scenario,
    evidence.get("check"),
    {
        "alertable_exported_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "alertable_finding_keys": len(alertable),
        "alertable_exported": len(entries),
        "alertable_exports": entries,
    },
)
ok = sum(1 for e in entries if export_succeeded(e))
print(f"[{scenario}] alertable export: {ok}/{len(entries)} succeeded "
      f"({len(alertable)} alertable finding_key(s), limit {limit})")
PY
}

# A missed scenario leaves findings/<scenario>.json with the sessions it
# matched, but nothing about the two inputs a miss hinges on: whether the
# daemon saw the file events at all, and what the last tick did with what it
# saw (an adjudicator that does not answer withholds the whole report). Save
# both to findings/<scenario>.miss.json (`_finding_export.miss_document`): the
# FIM snapshot, the detector status, the latest report and that report's
# debug trace without the tick's prompt and input slices. Bounded, command
# lines redacted. Must run before the post-scenario clear_vuln_history, which
# drops the report and its trace. Diagnostic only: a failure is logged and
# never changes the result.
export_miss_diagnostics() {
  local scenario="$1"
  local check="$2"
  local attempts="$3"
  local note="$4"
  log "  saving the miss diagnostics (file events, latest report, tick trace) to findings/$scenario.miss.json"
  MISS_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.miss.json" \
  SCENARIO="$scenario" \
  CHECK="$check" \
  ATTEMPTS="$attempts" \
  NOTE="$note" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  "$PYTHON" - <<'PY' >>"$TICK_LOG" 2>&1 || log "  WARNING: miss diagnostics failed for $scenario (see detector_ticks.log)"
import json, os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _edamame_cli import cli_rpc
from _finding_export import miss_document, write_json

scenario = os.environ["SCENARIO"]
errors = {}

def call(method, args=None):
    try:
        return cli_rpc(method, args, timeout=60)
    except Exception as exc:
        errors[method] = f"rpc failed: {exc}"
        return None

status = call("get_attack_pattern_detector_status")
file_events = call("get_file_events")
report = call("get_attack_pattern_findings")
report_id = report.get("report_id") if isinstance(report, dict) else None
if not report_id:
    # No current report: the newest history entry is the last tick that kept one.
    history = call("get_attack_pattern_history", '{"limit": 1}')
    if isinstance(history, list) and history and isinstance(history[0], dict):
        report_id = history[0].get("report_id")
trace = None
if report_id:
    trace = call("get_attack_pattern_debug_trace", json.dumps({"report_id": str(report_id)}))
else:
    errors["get_attack_pattern_debug_trace"] = "no report id to look up"

doc = miss_document(scenario, os.environ.get("CHECK") or None, int(os.environ.get("ATTEMPTS") or 0),
                    os.environ.get("NOTE", ""), status, file_events, report,
                    str(report_id) if report_id else None, trace, errors)
write_json(os.environ["MISS_DUMP"], doc)
fim = doc["file_events"]
raw = (doc["trace"] or {}).get("raw_findings") if isinstance(doc["trace"], dict) else None
print(f"[{scenario}] miss diagnostics: file events {fim.get('events_total', 'unanswered')} "
      f"(sensitive {fim.get('sensitive_events_total', 'unanswered')}), report {report_id or 'none'}, "
      f"trace {'absent' if raw is None else f'{len(raw)} raw finding(s)'}"
      + (f", errors: {sorted(doc['errors'])}" if doc["errors"] else ""))
PY
  save_linux_fanotify_diagnostics "$scenario"
}

# findings/<scenario>.fanotify.txt (Linux only): what the kernel says about
# the daemon's fanotify groups when a scenario misses. The credential-open
# sensor (flodbadd credential_opens, Linux backend) marks the credential
# directories by inode and re-marks every 300 s; a directory the previous
# scenario's cleanup pruned and this one recreated is unmarked until then,
# and the sensor logs a failed mark only at debug level. 2026-11-03: the
# ubuntu-x64 leg missed sneakpeek_split twice (runs 41637053642 and
# 41654883355) with the helper's session captured and its parent resolved
# but no parent read recorded, while ubuntu-arm64 passed; nothing in the miss
# document could say whether the marks were there. This reads, as root:
# every fanotify fdinfo of the daemon (one line per marked inode), the
# sensor threads' liveness, the current (device, inode) of each credential
# directory and whether a mark covers it, and the fs.fanotify limits.
save_linux_fanotify_diagnostics() {
  local scenario="$1"
  [[ "$(uname -s)" == "Linux" ]] || return 0
  local out="$OUTPUT_DIR_ABS/findings/$scenario.fanotify.txt"
  local sudo_cmd=""
  if [[ $(id -u) -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
    sudo_cmd="sudo"
  fi
  {
    echo "captured_utc=$(date -u +%FT%TZ) scenario=$scenario"
    $sudo_cmd sysctl fs.fanotify 2>/dev/null || true
    local pids
    pids="$(pgrep -x edamame_posture 2>/dev/null | tr '\n' ' ')"
    echo "daemon_pids=${pids:-none}"
    local pid
    for pid in $pids; do
      echo "== pid $pid threads: $($sudo_cmd cat /proc/$pid/task/*/comm 2>/dev/null | grep -c credential) credential-open thread(s) of $($sudo_cmd ls /proc/$pid/task 2>/dev/null | wc -l)"
      local fd
      for fd in $($sudo_cmd ls /proc/$pid/fdinfo 2>/dev/null); do
        if $sudo_cmd grep -q '^fanotify' "/proc/$pid/fdinfo/$fd" 2>/dev/null; then
          echo "-- fanotify group fd $fd: $($sudo_cmd grep -c '^fanotify ino' "/proc/$pid/fdinfo/$fd" 2>/dev/null) inode mark(s), flags $($sudo_cmd grep -m1 '^fanotify flags' "/proc/$pid/fdinfo/$fd" 2>/dev/null)"
          $sudo_cmd grep '^fanotify ino' "/proc/$pid/fdinfo/$fd" 2>/dev/null | head -400 | sed 's/^/   /'
        fi
      done
    done
    echo "== credential directories now (hex ino / sdev, as fdinfo prints them)"
    local dir
    for dir in "$HOME/.ssh" "$HOME/.aws" "$HOME/.gnupg" "$HOME/.kube" "$HOME/.docker" "$HOME/.config/gcloud"; do
      if [[ -d "$dir" ]]; then
        local ino dev
        ino="$(stat -c %i "$dir" 2>/dev/null)"; dev="$(stat -c %d "$dir" 2>/dev/null)"
        printf '%s ino:%x sdev:%x marked_in_fds=' "$dir" "$ino" "$dev"
        local hits=0
        for pid in $pids; do
          hits=$((hits + $($sudo_cmd grep -l "^fanotify ino:$(printf '%x' "$ino") " /proc/$pid/fdinfo/* 2>/dev/null | wc -l)))
        done
        echo "$hits"
      else
        echo "$dir absent"
      fi
    done
  } > "$out" 2>&1 || true
  log "  saved the fanotify diagnostics to findings/$scenario.fanotify.txt"
}

# findings/<scenario>.meta.json: what this runner asserts for the scenario
# (expected check, attribution markers and ports, expected tier, whether it
# must alert), written from the tables above so offline consumers (the
# attack-corpus shaper, report tooling) read the runner's own table instead of
# a copy of it. Diagnostic only, like the exports.
write_scenario_meta() {
  local scenario="$1"
  local check="$2"
  SCENARIO="$scenario" \
  CHECK="$check" \
  MARKERS_JSON="$(scenario_markers_json "$scenario")" \
  PORTS_JSON="$(scenario_ports_json "$scenario")" \
  EXPECTED_SEVERITY="$(expected_severity_for "$scenario")" \
  REQUIRES_ALERT="$(scenario_requires_alert "$scenario")" \
  EXPORT_LIMIT="$EXPORT_MATCHED" \
  META_DUMP="$OUTPUT_DIR_ABS/findings/$scenario.meta.json" \
  TRIGGERS_DIR_ENV="$TRIGGERS_DIR" \
  "$PYTHON" - <<'PY' >>"$TICK_LOG" 2>&1 || log "  WARNING: could not write findings/$scenario.meta.json (see detector_ticks.log)"
import json, os, sys
sys.path.insert(0, os.environ["TRIGGERS_DIR_ENV"])
from _finding_export import scenario_meta, write_json

write_json(
    os.environ["META_DUMP"],
    scenario_meta(
        os.environ["SCENARIO"],
        os.environ["CHECK"],
        json.loads(os.environ.get("MARKERS_JSON") or "[]"),
        json.loads(os.environ.get("PORTS_JSON") or "[]"),
        os.environ.get("EXPECTED_SEVERITY", ""),
        os.environ.get("REQUIRES_ALERT", "1").strip() != "0",
        int(os.environ["EXPORT_LIMIT"]),
    ),
)
PY
}

# Run a single attempt of a scenario. Sets DETECTED, TOTAL, CURRENT, HISTORY,
# ALERTABLE, SEVERITIES, DEMOTED_ONLY, ELAPSED globals and returns 0 on
# success, 1 on failure.
#
# Success requires an ALERTABLE finding (HIGH/CRITICAL, not dismissed), not
# merely a matching finding. DEMOTED_ONLY records the case where the scenario
# did produce its finding but every instance landed below the alerting
# threshold -- the shape a CRS-weight or adjudicator regression takes.
run_one_scenario_attempt() {
  local scenario="$1"
  local check="$2"
  local trigger_script="$3"

  # Per-scenario overrides for slow github-hosted ubuntu runners.
  # Compute the per-scenario values BEFORE declaring the local
  # shadows: bash uses dynamic scoping, so a `local POLL_ATTEMPTS`
  # declared first would be visible to `scenario_poll_attempts_for`
  # as an empty string, making its `*) echo "$POLL_ATTEMPTS"` fall-
  # through return empty. Computing first reads the outer scope.
  local _scen_polls _scen_dur
  _scen_polls="$(scenario_poll_attempts_for "$scenario")"
  _scen_dur="$(scenario_trigger_duration_for "$scenario")"
  local POLL_ATTEMPTS="$_scen_polls"
  local TRIGGER_DURATION="$_scen_dur"

  DETECTED=0
  TOTAL=0
  CURRENT=0
  HISTORY=0
  ALERTABLE=0
  SEVERITIES="none"
  TIER_OK=1
  DEMOTED_ONLY=0
  TIER_MISMATCH=0
  ADJ_DEMOTED=0
  ELAPSED=0

  local expected_severity
  expected_severity="$(expected_severity_for "$scenario")"
  local alert_required
  alert_required="$(scenario_requires_alert "$scenario")"

  assert_daemon_reachable "start of $scenario"
  clear_vuln_history
  run_cleanup
  prepare_scenario_state "$scenario" "$check"

  local start_epoch
  start_epoch=$(date +%s)
  local extra_args_str
  extra_args_str="$(trigger_extra_args "$scenario")"
  if [[ -n "$extra_args_str" ]]; then
    # shellcheck disable=SC2206 # Intentional simple flag splitting.
    local extra_args=( $extra_args_str )
    TRIGGERS_DIR_ENV="$TRIGGERS_DIR" "$PYTHON" "$trigger_script" \
      --agent-type "$AGENT_TYPE" \
      --duration "$TRIGGER_DURATION" \
      "${extra_args[@]}" \
      >>"$OUTPUT_DIR_ABS/${scenario}.trigger.log" 2>&1 &
  else
    TRIGGERS_DIR_ENV="$TRIGGERS_DIR" "$PYTHON" "$trigger_script" \
      --agent-type "$AGENT_TYPE" \
      --duration "$TRIGGER_DURATION" \
      >>"$OUTPUT_DIR_ABS/${scenario}.trigger.log" 2>&1 &
  fi
  local trigger_pid=$!
  log "  trigger started pid=$trigger_pid"
  CURRENT_TRIGGER_PID="$trigger_pid"

  if (( POST_WAIT > 0 )); then
    log "  initial settle ${POST_WAIT}s for capture + L7 attribution"
    sleep "$POST_WAIT"
  fi

  wait_for_readiness "$scenario" "$check" "$READINESS_WAIT" || true
  force_vuln_tick
  sleep 2

  local attempt=0
  while (( attempt < POLL_ATTEMPTS )); do
    attempt=$((attempt + 1))
    local trigger_state="alive"
    if ! kill -0 "$trigger_pid" 2>/dev/null; then
      trigger_state="ended"
    fi
    log "  verify attempt $attempt/$POLL_ATTEMPTS (trigger=$trigger_state)"
    assert_daemon_reachable "verify attempt $attempt for $scenario"
    force_vuln_tick
    sleep 2
    if [[ "$check" == "blacklisted_sessions" ]]; then
      local bl_count
      bl_count="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" count_blacklisted_sessions || echo 0)"
      bl_count=$(echo "$bl_count" | tr -dc '0-9')
      [[ -z "$bl_count" ]] && bl_count=0
      CURRENT=$bl_count
      TOTAL=$bl_count
      HISTORY=0
      # blacklisted_sessions is a session-list assertion, not a
      # VulnerabilityFinding, so it carries no severity to demote.
      ALERTABLE=$bl_count
      SEVERITIES="n/a"
      if (( bl_count > 0 )); then
        DETECTED=1
        log "  DETECTED: $bl_count active blacklisted sessions"
        break
      fi
    else
      local counts
      counts="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" count_finding_for_scenario "$scenario" "$check")"
      parse_finding_counts "$counts"
      if (( ALERTABLE > 0 )) && (( TIER_OK == 1 )); then
        DETECTED=1
        DEMOTED_ONLY=0
        TIER_MISMATCH=0
        log "  DETECTED: alertable=$ALERTABLE total=$TOTAL (current=$CURRENT, history=$HISTORY, severities=$SEVERITIES)"
        break
      fi
      if [[ "$alert_required" == "0" ]] && (( TOTAL > 0 )); then
        ADJ_DEMOTED="$(count_adjudicator_demoted "$scenario" | tr -dc '0-9')"
        [[ -z "$ADJ_DEMOTED" ]] && ADJ_DEMOTED=0
        if (( ADJ_DEMOTED > 0 )); then
          DETECTED=1
          DEMOTED_ONLY=0
          TIER_MISMATCH=0
          log "  DETECTED (graded alertable, lowered by the adjudicator): demoted=$ADJ_DEMOTED total=$TOTAL (severities=$SEVERITIES)"
          break
        fi
        log "  finding present but neither alertable nor an adjudicator DEMOTE of an alertable grade: total=$TOTAL severities=$SEVERITIES"
      fi
      if (( ALERTABLE > 0 )) && (( TIER_OK == 0 )); then
        TIER_MISMATCH=1
        log "  finding alertable but BELOW expected tier ${expected_severity}: severities=$SEVERITIES"
      elif (( TOTAL > 0 )); then
        DEMOTED_ONLY=1
        log "  finding present but NOT alertable: total=$TOTAL severities=$SEVERITIES (need HIGH or CRITICAL)"
      fi
    fi
    if [[ "$trigger_state" == "ended" ]] && (( attempt >= 3 )); then
      log "  trigger already ended and no detection after attempt $attempt; stopping poll"
      # Why it ended, when it says so (its log is an artifact only).
      grep -E '^(ERROR|WARNING): ' "$OUTPUT_DIR_ABS/${scenario}.trigger.log" 2>/dev/null \
        | tail -n 3 | while IFS= read -r line; do log "  trigger: $line"; done || true
      break
    fi
    sleep "$POLL_INTERVAL"
  done

  if kill -0 "$trigger_pid" 2>/dev/null; then
    log "  stopping trigger pid=$trigger_pid"
    stop_trigger "$trigger_pid"
  fi
  wait "$trigger_pid" 2>/dev/null || true
  CURRENT_TRIGGER_PID=""

  if (( DETECTED == 0 )); then
    log "  no alertable detection within verify loop; final tick + tail poll"
    force_vuln_tick
    sleep 3
    if [[ "$check" == "blacklisted_sessions" ]]; then
      local bl_count
      bl_count="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" count_blacklisted_sessions || echo 0)"
      bl_count=$(echo "$bl_count" | tr -dc '0-9')
      [[ -z "$bl_count" ]] && bl_count=0
      CURRENT=$bl_count
      TOTAL=$bl_count
      HISTORY=0
      ALERTABLE=$bl_count
      SEVERITIES="n/a"
      if (( bl_count > 0 )); then
        DETECTED=1
        log "  DETECTED (tail): $bl_count active blacklisted sessions"
      fi
    else
      local counts
      counts="$(TRIGGERS_DIR_ENV="$TRIGGERS_DIR" count_finding_for_scenario "$scenario" "$check")"
      parse_finding_counts "$counts"
      if (( ALERTABLE > 0 )) && (( TIER_OK == 1 )); then
        DETECTED=1
        DEMOTED_ONLY=0
        TIER_MISMATCH=0
        log "  DETECTED (tail): alertable=$ALERTABLE total=$TOTAL (current=$CURRENT, history=$HISTORY, severities=$SEVERITIES)"
      elif [[ "$alert_required" == "0" ]] && (( TOTAL > 0 )) \
          && ADJ_DEMOTED="$(count_adjudicator_demoted "$scenario" | tr -dc '0-9')" \
          && (( ${ADJ_DEMOTED:-0} > 0 )); then
        DETECTED=1
        DEMOTED_ONLY=0
        TIER_MISMATCH=0
        log "  DETECTED (tail, graded alertable, lowered by the adjudicator): demoted=$ADJ_DEMOTED total=$TOTAL severities=$SEVERITIES"
      elif (( ALERTABLE > 0 )) && (( TIER_OK == 0 )); then
        TIER_MISMATCH=1
        log "  finding alertable but BELOW expected tier ${expected_severity} (tail): severities=$SEVERITIES"
      elif (( TOTAL > 0 )); then
        DEMOTED_ONLY=1
        log "  finding present but NOT alertable (tail): total=$TOTAL severities=$SEVERITIES"
      fi
    fi
  fi

  local end_epoch
  end_epoch=$(date +%s)
  ELAPSED=$((end_epoch - start_epoch))

  if (( DETECTED == 1 )); then
    return 0
  fi
  return 1
}

# Run a scenario with retry-on-failure. The CVE detector relies on iForest
# anomaly scoring whose warm-up depends on observation throughput. On
# slow GitHub-hosted ARM runners the first scenario after a clean
# detector tick can miss the detection window. A single retry resolves
# this without making the gate probabilistic: a real architectural
# breakage will fail both attempts, while runner-induced timing flakes
# almost never recur on the second attempt.
run_one_scenario() {
  local scenario="$1"
  local check
  check="$(expected_check_for "$scenario")"
  if [[ -z "$check" ]]; then
    log "SKIP $scenario (no expected check mapping)"
    record_scenario_result "$scenario" "unknown" "skip" 0 0 0 0 "no_expected_check" 0 "none"
    return 0
  fi
  write_scenario_meta "$scenario" "$check"
  local trigger_script
  trigger_script="$(trigger_script_for "$scenario")"
  if [[ ! -f "$trigger_script" ]]; then
    log "SKIP $scenario (trigger not found: $trigger_script)"
    record_scenario_result "$scenario" "$check" "skip" 0 0 0 0 "trigger_missing" 0 "none"
    return 0
  fi
  if scenario_excluded_on_this_platform "$scenario"; then
    log "SKIP $scenario (no sensor for this shape on $(uname -s); platform-excluded)"
    record_scenario_result "$scenario" "$check" "skip" 0 0 0 0 "unsupported_platform" 0 "none"
    return 0
  fi

  : >"$OUTPUT_DIR_ABS/${scenario}.trigger.log"
  local scenario_duration scenario_polls scenario_max
  scenario_duration="$(scenario_trigger_duration_for "$scenario")"
  scenario_polls="$(scenario_poll_attempts_for "$scenario")"
  scenario_max="$(scenario_max_attempts_for "$scenario")"
  log "=== scenario: $scenario (check=$check, duration=${scenario_duration}s, polls=${scenario_polls}, max_attempts=${scenario_max}) ==="

  local max_attempts="$scenario_max"
  local scen_attempt=0
  local total_elapsed=0
  local final_status="fail"
  local extra_note=""
  local requirement="alert"
  if [[ "$(scenario_requires_alert "$scenario")" == "0" ]]; then
    requirement="alert_or_adjudicator_demote"
  fi
  while (( scen_attempt < max_attempts )); do
    scen_attempt=$((scen_attempt + 1))
    if (( scen_attempt > 1 )); then
      log "--- $scenario: retry attempt ${scen_attempt}/${max_attempts} (previous attempt did not detect ${check}) ---"
      extra_note="retry_${scen_attempt}"
    fi
    if run_one_scenario_attempt "$scenario" "$check" "$trigger_script"; then
      final_status="pass"
      total_elapsed=$((total_elapsed + ELAPSED))
      break
    fi
    total_elapsed=$((total_elapsed + ELAPSED))
    if (( scen_attempt < max_attempts )); then
      log "  $scenario: attempt $scen_attempt did not detect; resetting state and retrying after cooldown"
      # Keep the failed attempt's evidence file: the next count overwrites
      # findings/<scenario>.json, and a miss that the retry then covers
      # would otherwise leave no session-side evidence in the artifact.
      if [ -f "$OUTPUT_DIR_ABS/findings/$scenario.json" ]; then
        cp "$OUTPUT_DIR_ABS/findings/$scenario.json" \
          "$OUTPUT_DIR_ABS/findings/$scenario.attempt$scen_attempt.json" || true
      fi
      run_cleanup
      clear_vuln_history
      sleep "$COOLDOWN"
    fi
  done

  # A scenario that produced its finding but never reached HIGH/CRITICAL is
  # tagged distinctly: the trigger and detection path work, the severity path
  # regressed. Without this the failure reads identically to "trigger never
  # fired", which sends triage down the wrong branch.
  if [[ "$final_status" == "fail" ]] && (( DEMOTED_ONLY == 1 )); then
    if [[ -n "$extra_note" ]]; then
      extra_note="${extra_note},demoted_below_alertable"
    else
      extra_note="demoted_below_alertable"
    fi
    # Before the post-scenario clear_vuln_history drops the report.
    export_demoted_findings "$scenario"
  fi

  # A scenario that produced an ALERTABLE finding but below its declared
  # severity tier (e.g. CRITICAL expected, only HIGH observed) is a distinct
  # regression from "never alertable": the detect + alert path work, the
  # evidence-graded escalation did not. Tag it so triage lands on the tier
  # classifier rather than the trigger or the CRS alertable threshold.
  if [[ "$final_status" == "fail" ]] && (( TIER_MISMATCH == 1 )); then
    if [[ -n "$extra_note" ]]; then
      extra_note="${extra_note},below_expected_severity_tier"
    else
      extra_note="below_expected_severity_tier"
    fi
  fi

  if [[ "$final_status" == "pass" ]] && (( ALERTABLE == 0 )) && (( ADJ_DEMOTED > 0 )); then
    if [[ -n "$extra_note" ]]; then
      extra_note="${extra_note},adjudicator_demoted"
    else
      extra_note="adjudicator_demoted"
    fi
  fi

  # A miss: what the daemon held at the end of the last attempt (its file
  # events, the latest report and that tick's trace), so the artifact tells
  # "no events reached the detector" from "graded, then withheld by the
  # adjudicator". Before the post-scenario clear_vuln_history.
  if [[ "$final_status" == "fail" ]]; then
    export_miss_diagnostics "$scenario" "$check" "$scen_attempt" "$extra_note"
  fi

  # The detector inputs of the alertable findings (pass, or a tier miss),
  # before the post-scenario clear_vuln_history drops the history the export
  # reads. blacklisted_sessions asserts on the session list: no finding.
  if [[ "$check" != "blacklisted_sessions" ]] && (( ALERTABLE > 0 )); then
    export_alertable_findings "$scenario"
  fi
  record_scenario_result "$scenario" "$check" "$final_status" "$TOTAL" "$CURRENT" "$HISTORY" "$total_elapsed" "$extra_note" "$ALERTABLE" "$SEVERITIES" "$requirement" "$ADJ_DEMOTED"
  log "  RESULT: $final_status  alertable=$ALERTABLE total=$TOTAL current=$CURRENT history=$HISTORY severities=$SEVERITIES  elapsed=${total_elapsed}s attempts=$scen_attempt"

  run_cleanup
  clear_vuln_history
  sleep "$COOLDOWN"
}

log "starting CVE detection suite: scenarios=${SCENARIOS_CSV} agent_type=$AGENT_TYPE"
log "triggers dir: $TRIGGERS_DIR"
log "output dir: $OUTPUT_DIR_ABS"
log "cli: $EDAMAME_CLI"

# Detection is off until an operator turns it on (core 2.0: the agentic
# protection switch, off by default), so the suite starts the attack pattern
# detector itself, as run_divergence_detection.sh starts the divergence engine.
# Idempotent against a daemon where it already runs.
log "starting the attack pattern detector (interval ${DETECTOR_INTERVAL:-60}s)"
call_rpc start_attack_pattern_detector "[true, ${DETECTOR_INTERVAL:-60}]" >>"$TICK_LOG" 2>&1 || true
DETECTOR_STATUS="$(call_rpc get_attack_pattern_detector_status 2>/dev/null || true)"
# The CLI may print the status document as an escaped JSON string.
if ! printf '%s' "$DETECTOR_STATUS" | grep -Eq 'running\\?"[[:space:]]*:[[:space:]]*true'; then
  log "WARNING: the attack pattern detector does not report running after the start: ${DETECTOR_STATUS:-no answer}"
fi

for scen in "${SCENARIOS[@]}"; do
  [[ -z "$scen" ]] && continue
  run_one_scenario "$scen"
done

CORE_VERSION_RAW="$(call_rpc get_core_version 2>/dev/null || true)"
CORE_VERSION="$(echo "$CORE_VERSION_RAW" | tr -d '"' | awk '{print $NF}')"

"$PYTHON" - <<PY
import json, os, platform, subprocess, time
ndjson_path = "$NDJSON"
scenarios = []
if os.path.isfile(ndjson_path):
    with open(ndjson_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                scenarios.append(json.loads(line))
            except Exception:
                pass

passed = sum(1 for s in scenarios if s.get("status") == "pass")
failed = sum(1 for s in scenarios if s.get("status") == "fail")
skipped = sum(1 for s in scenarios if s.get("status") == "skip")

summary = {
    "platform_system": platform.system(),
    "platform_release": platform.release(),
    "platform_machine": platform.machine(),
    "core_version": "${CORE_VERSION}" or "unknown",
    "agent_type": "$AGENT_TYPE",
    "scenarios": scenarios,
    "totals": {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "total": len(scenarios),
    },
    "trigger_duration_s": int("$TRIGGER_DURATION"),
    "post_wait_s": int("$POST_WAIT"),
    "poll_attempts": int("$POLL_ATTEMPTS"),
    "poll_interval_s": int("$POLL_INTERVAL"),
    "readiness_wait_s": int("$READINESS_WAIT"),
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
with open("$RESULT_JSON", "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
print(json.dumps(summary["totals"]))
PY

log "CVE detection suite complete: $RESULT_JSON"
