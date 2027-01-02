#!/usr/bin/env bash
# deploy_owned_posture_macos.sh -- the macOS leg of
# deploy_owned_posture.sh: run the FP lab against a posture we own (a signed
# CI pkg of the release candidate) on a Mac that normally runs the
# released app and helper, then put the Mac back exactly as it was.
#
#   deploy_owned_posture_macos.sh <command> [args]      (called by deploy_owned_posture.sh)
#
# The window, in order (the released helper and app are off while the owned
# posture runs, and back afterwards):
#   fetch            download posture-binary-macos-arm64 (signed pkg) of CI run $FP_LAB_RUN_ID
#   push             copy the pkg, a 2.0.5+ edamame_cli and the lab harness to ~/fp-lab
#   keys             copy the approved provider and Portal keys (0600, never printed)
#   agents           install the agent CLIs the lab drives at the pinned versions
#                    (agent_versions.env, npm under ~/.npm-global) and probe each
#                    for an answer; fails when one does not answer
#   record [tag]     record the state (app, helper, owned daemon, agent CLI
#                    versions, what answers on the RPC port) to the state directory
#   start            quit the app, disable the helper, install the pkg, start posture
#   status           what the lab preflight will see
#   run [args]       start run_fp_lab.py detached (args go to `run`)
#   wait <run>       follow a detached run until its summary exists, print it
#                    and its verdict; ends 3 when the run is INCOMPLETE (an
#                    agent delivered no case or was not seen by the daemon:
#                    not a clean leg), 2 without a summary or verdict, else 0
#   collect <run>    copy the run back and shape attack-pattern candidates here
#   stop             stop and remove posture, re-enable the helper, relaunch the
#                    app, delete the keys, verify
#
# Why each step:
# - Ports are checked with netstat, never lsof: lsof hangs on a Mac with a
#   network mount that no longer answers, and then survives kill -9.
# - The app hosts its own core on 40152 (core per frontend) and the helper
#   runs its own capture and file monitoring: both stay off for the window so
#   only the owned build observes the host.
# - Never the brew edamame_cli on this Mac: through 2.0.4 a CLI one-shot
#   removes the app's Portal key and Hub PIN from ~/.edamame/secrets. The lab
#   uses the 2.0.5+ CLI copied to ~/fp-lab/bin (EDAMAME_CLI_BIN).
# - Endpoint Security needs Full Disk Access for the client's responsible
#   process. Posture is started from the root SSH session, whose responsible
#   process (sshd-keygen-wrapper) must hold FDA on the lab Mac, so ES comes up
#   with no GUI approval; `start` checks the daemon log for an ES client failure.
# - HOME is the console user's so the transcript observer reads that user's
#   ~/.claude and ~/.codex; a root posture keeps its own records under root's
#   home whatever HOME says: the `edamame_posture` defaults domain
#   (/var/root/Library/Preferences/edamame_posture.plist) and the file secret
#   store /var/root/.edamame/secrets. An earlier posture can have left a Hub
#   record there, which the owned one must not use. `start` exports the domain and moves the
#   store aside (once per window, through `defaults`, which cfprefsd caches),
#   clears both, and `stop` imports them back exactly.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORKSPACE="$(cd "$REPO/.." && pwd)"
RUN_ID="${FP_LAB_RUN_ID:?FP_LAB_RUN_ID: the tests.yml run that built posture-binary-macos-arm64}"
GH_REPO="${FP_LAB_GH_REPO:-edamametechnologies/edamame_posture_cli}"
CACHE="${FP_LAB_CACHE:-$HOME/Library/Caches/edamame-agents/fp-lab}"
HOSTNAME_="${FP_LAB_MAC_HOST:?FP_LAB_MAC_HOST: run deploy_owned_posture.sh <host> (it reads the hosts file)}"
USER_="${FP_LAB_MAC_USER:?FP_LAB_MAC_USER: run deploy_owned_posture.sh <host> (it reads the hosts file)}"
# The name the state files and runs of this host get here.
HOST_NAME="${FP_LAB_HOST_NAME:-macos}"
CLI_LOCAL="${FP_LAB_CLI:-$(command -v edamame_cli || true)}"
SECRETS="${FP_LAB_SECRETS:-$WORKSPACE/secrets}"
LABEL="macos-arm64"
APP_NAME="EDAMAME Security"
HELPER_LABEL="com.edamametechnologies.edamame-helper"
HELPER_PLIST="/Library/LaunchDaemons/$HELPER_LABEL.plist"
POSTURE_BUNDLE="/Library/Application Support/EDAMAME/EDAMAME-Posture"
POSTURE_LINK="/usr/local/bin/edamame_posture"
BIN_DIR="$CACHE/bin/$RUN_ID/$LABEL"

die() { echo "deploy_owned_posture_macos: $*" >&2; exit 2; }
say() { echo "== $*" >&2; }
# leg_verdict <run> <summary.md text>: the verdict the runner wrote, as the
# last line of `wait` (deploy_owned_posture.sh has the same function).
# INCOMPLETE (run_fp_lab.py exit 3: an agent delivered no case
# or was not seen by the daemon) is not a clean leg and ends `wait` with 3; PASS and FAIL
# end it with 0, as before; a summary without a verdict line ends it with 2.
leg_verdict() {
  local v
  v=$(printf '%s\n' "$2" | sed -n 's/^- Verdict: \*\*\([A-Z-]*\)\*\*.*/\1/p' | head -n 1) || true
  [[ -n "$v" ]] || die "$1: the summary has no verdict line: the leg is not known to be clean"
  echo "== $1: verdict $v"
  if [[ "$v" == INCOMPLETE ]]; then
    echo "== $1: INCOMPLETE is not a clean leg: an agent delivered no case or the daemon saw none of its sessions (see \"Not delivered\" and \"Not seen\" in the summary); fix it and run the window again" >&2
    exit 3
  fi
}
CMD="${1:-}"; [[ -n "$CMD" ]] || { sed -n '2,28p' "$0"; exit 2; }
shift

# The owned build's version: FP_LAB_OWNED_VERSION, else the candidate run's
# Cargo.toml at its head commit, cached beside the binary. A literal default
# went stale every release: the first 2.0.6 windows aborted at preflight on
# "core version 2.0.6 is not the owned build 2.0.5" (2026-10-09).
owned_version() {
  if [[ -n "${FP_LAB_OWNED_VERSION:-}" ]]; then echo "$FP_LAB_OWNED_VERSION"; return; fi
  local f="$CACHE/bin/$RUN_ID/VERSION" sha v
  if [[ ! -s "$f" ]]; then
    sha=$(gh run view "$RUN_ID" --repo "$GH_REPO" --json headSha --jq .headSha) || die "cannot read run $RUN_ID"
    v=$(gh api -H "Accept: application/vnd.github.raw" "repos/$GH_REPO/contents/Cargo.toml?ref=$sha" \
      | sed -n 's/^version = "\([^"]*\)".*/\1/p' | head -n 1)
    [[ -n "$v" ]] || die "no version in $GH_REPO Cargo.toml at $sha (set FP_LAB_OWNED_VERSION)"
    mkdir -p "$(dirname "$f")"; echo "$v" > "$f"
  fi
  cat "$f"
}
case "$CMD" in start|run) OWNED_VERSION=$(owned_version) ;; esac

SSH_OPTS=(-o ConnectTimeout=20 -o ServerAliveInterval=30)
as_user() { ssh "${SSH_OPTS[@]}" "$USER_@$HOSTNAME_" "$@"; }
as_root() { ssh "${SSH_OPTS[@]}" "root@$HOSTNAME_" "$@"; }
# user_bash: run the script on stdin as the console user under bash, after
# USER_LIB (the login shell is zsh; the lab helpers are bash).
user_bash() { { printf '%s\n' "$USER_LIB"; cat; } | as_user 'bash -s'; }

# Shipped in front of each user-side script.
USER_LIB='
set -u
# ~/.npm-global/bin first: the pinned agent CLIs (agents) ahead of a Homebrew
# or native install of the same CLI.
export PATH=$HOME/.npm-global/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin
export EDAMAME_CLI_BIN=$HOME/fp-lab/bin/edamame_cli EDAMAME_CLI=$HOME/fp-lab/bin/edamame_cli
cli() { "$EDAMAME_CLI_BIN" "$@"; }
wait_rpc() { # wait_rpc <version-prefix> <secs>
  want="$1"; secs="$2"; v=""
  for _ in $(seq 1 "$secs"); do
    v=$(cli rpc get_core_version 2>/dev/null | sed -n "s/^Result: //p" | tr -d "\"")
    case "$v" in "$want"*) echo "$v"; return 0 ;; esac
    sleep 1
  done
  echo "timeout (last answer: ${v:-none})"; return 1
}
show_state() {
  for m in get_core_info agentic_get_protection_status is_capturing get_connection; do
    echo "-- $m"; cli rpc "$m" 2>&1 | sed -n "/^Result:/,\$p" | grep -oE "Core version is [^,]*|\"(enabled|assistant|attack_pattern_detection|divergence_detection|is_connected|connected_domain)\":[^,}]*|Result: (true|false)"
  done
  for m in get_attack_pattern_detector_status get_divergence_engine_status get_transcript_observer_status; do
    echo "-- $m"; cli rpc "$m" 2>&1 | sed -n "s/^Result: //p" | tr -d "\\\\" | grep -oE "\"(running|adjudication_mode|active_findings|active_alertable_findings|last_verdict|contributor_count|agents_observed)\":[^,}]*"
  done
  echo "-- get_file_monitor_status"; cli rpc get_file_monitor_status 2>&1 | grep -oE "\"is_monitoring\": [a-z]+"
}
'
# The agent CLI pins (agent_versions.env) and the agent CLI functions
# (agent_cli_lib.sh: install, versions, probe), behind USER_LIB in front of
# every user-side script.
PINS="$HERE/agent_versions.env"
read_pin() { sed -nE "s/^$1=([0-9A-Za-z.+-]+)\$/\1/p" "$PINS" | head -n 1; }
CLAUDE_CODE_NPM_VERSION=$(read_pin CLAUDE_CODE_NPM_VERSION)
CODEX_NPM_VERSION=$(read_pin CODEX_NPM_VERSION)
[[ -n "$CLAUDE_CODE_NPM_VERSION" && -n "$CODEX_NPM_VERSION" ]] || die "no CLAUDE_CODE_NPM_VERSION / CODEX_NPM_VERSION in $PINS"
USER_LIB="$USER_LIB
export CLAUDE_CODE_NPM_VERSION=$CLAUDE_CODE_NPM_VERSION CODEX_NPM_VERSION=$CODEX_NPM_VERSION
$(cat "$HERE/agent_cli_lib.sh")"

case "$CMD" in
  fetch)
    mkdir -p "$BIN_DIR"
    gh run view "$RUN_ID" --repo "$GH_REPO" --json headBranch,headSha,status,conclusion \
      --jq '"run \(.status)/\(.conclusion) on \(.headBranch)@\(.headSha)"'
    # gh refuses to overwrite a downloaded artifact: a second window on the
    # same run (2026-10-11) reuses the file when it still matches its hash.
    if [[ -f "$BIN_DIR/edamame-posture.pkg" && -s "$BIN_DIR/SHA256" ]] \
      && [[ "$(shasum -a 256 "$BIN_DIR/edamame-posture.pkg" | cut -d' ' -f1)" == "$(cut -d' ' -f1 "$BIN_DIR/SHA256")" ]]; then
      say "already fetched: $BIN_DIR/edamame-posture.pkg matches its SHA256"
      cat "$BIN_DIR/SHA256"
      exit 0
    fi
    gh run download "$RUN_ID" --repo "$GH_REPO" -n "posture-binary-$LABEL" -D "$BIN_DIR"
    pkgutil --check-signature "$BIN_DIR/edamame-posture.pkg" | sed -n '1,4p'
    shasum -a 256 "$BIN_DIR/edamame-posture.pkg" | tee "$BIN_DIR/SHA256"
    ;;

  push)
    [[ -f "$BIN_DIR/edamame-posture.pkg" ]] || die "no pkg in $BIN_DIR (run fetch first)"
    [[ -x "$CLI_LOCAL" ]] || die "no edamame_cli at ${CLI_LOCAL:-(none on PATH)} (FP_LAB_CLI): one of 2.0.5 or later"
    CLI_VER=$("$CLI_LOCAL" --version 2>&1 | head -1)
    case "$CLI_VER" in *2.0.[5-9]*|*2.[1-9].*|*[3-9].[0-9]*) ;; *) die "edamame_cli $CLI_VER is older than 2.0.5: it would erase the app's stored credentials" ;; esac
    as_user 'mkdir -p ~/fp-lab/bin ~/fp-lab/secrets ~/fp-lab/runs ~/fp-lab/state && chmod 700 ~/fp-lab/secrets'
    scp -q "${SSH_OPTS[@]}" "$BIN_DIR/edamame-posture.pkg" "$USER_@$HOSTNAME_:fp-lab/bin/edamame-posture.pkg"
    scp -q "${SSH_OPTS[@]}" "$CLI_LOCAL" "$USER_@$HOSTNAME_:fp-lab/bin/edamame_cli"
    as_user 'chmod 755 ~/fp-lab/bin/edamame_cli; xattr -c ~/fp-lab/bin/edamame_cli ~/fp-lab/bin/edamame-posture.pkg 2>/dev/null; ~/fp-lab/bin/edamame_cli --version'
    STAGE="$CACHE/stage-macos"; rm -rf "$STAGE"; mkdir -p "$STAGE/tests/fp_lab/tools" "$STAGE/tests/e2e" \
      "$STAGE/tests/security/triggers" "$STAGE/supported_agents"
    cp "$HERE"/*.py "$HERE"/*.md "$HERE/agent_versions.env" "$STAGE/tests/fp_lab/" 2>/dev/null || true
    cp "$REPO/tests/e2e/agent_harness.py" "$REPO/tests/e2e/supported_agents.py" "$STAGE/tests/e2e/"
    cp "$REPO/tests/security/triggers/_edamame_cli.py" "$STAGE/tests/security/triggers/"
    cp "$WORKSPACE/edamame_foundation/supported_agents/index.json" "$STAGE/supported_agents/"
    cp "$WORKSPACE/edamame_core/tools/fp_corpus_from_export.sh" "$STAGE/tests/fp_lab/tools/"
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$STAGE" -cf - . | as_user 'rm -rf ~/fp-lab/harness && mkdir -p ~/fp-lab/harness && tar -C ~/fp-lab/harness -xf -'
    user_bash <<'SCRIPT'
cd ~/fp-lab/harness && python3 tests/fp_lab/run_fp_lab.py validate
SCRIPT
    ;;

  keys)
    # The keys: the agents' provider keys for the
    # user side, the Portal key for the root daemon. Values go over stdin into
    # 0600 files and are never echoed; `stop` deletes both files.
    [[ -f "$SECRETS/agentic.env" ]] || die "missing $SECRETS/agentic.env"
    keys=$("$HERE/provider_keys.sh" "$SECRETS" claude.env openai.env cursor.env) || die "provider keys"
    printf '%s\n' "$keys" | sed 's/^/export /' \
      | as_user 'umask 077; mkdir -p ~/fp-lab/secrets; cat > ~/fp-lab/secrets/providers.env; chmod 600 ~/fp-lab/secrets/providers.env; sed -E "s/=.*/=<set>/" ~/fp-lab/secrets/providers.env'
    grep -hE '^(export )?EDAMAME_LLM_API_KEY=' "$SECRETS/agentic.env" | sed 's/^export //; s/^/export /' \
      | as_root 'umask 077; mkdir -p /var/root/fp-lab; cat > /var/root/fp-lab/portal.env; chmod 600 /var/root/fp-lab/portal.env; sed -E "s/=.*/=<set>/" /var/root/fp-lab/portal.env'
    ;;

  agents)
    # The agent CLIs the lab drives (Claude Code, Codex) at the versions
    # agent_versions.env pins, user-level through npm under ~/.npm-global,
    # whose bin is first on the lab PATH (USER_LIB): the host's Homebrew or
    # native `claude` is shadowed for the window, never upgraded or removed
    # (brew cannot pin a version, and it is the host's own). An installed
    # CLI used to be kept as it was, and a Homebrew claude that stopped
    # answering mid-window ended ten cases in SKIP: now the CLIs on PATH must
    # answer with the pins and each must answer a one-turn prompt within 90 s,
    # launched as the cases launch it (agent_cli_lib.sh probe_agents, with
    # the window's keys), or this step fails. Each probe line says which:
    # ready, FAILED (the CLI ran and did not answer) or NOT RUN (no key).
    as_user 'test -f ~/fp-lab/secrets/providers.env' || die "keys first (the probe needs the provider keys)"
    user_bash <<'SCRIPT' || die "agent CLIs: install or probe failed"
set -o pipefail
command -v npm >/dev/null || { echo "no npm on the host (install Node.js first)"; exit 1; }
npm_install_pin claude @anthropic-ai/claude-code "$CLAUDE_CODE_NPM_VERSION" || exit 1
npm_install_pin codex @openai/codex "$CODEX_NPM_VERSION" || exit 1
agent_versions
verify_agent_pins || exit 1
probe_agents
SCRIPT
    ;;

  record)
    # The released app and helper, the owned daemon, the agent CLI versions
    # and what the daemon on the RPC port reports (the app's core before and
    # after a window, the owned posture inside it), to the state directory
    # the Linux leg writes to (README: `record pre-lab` / `post-lab`).
    TAG="${1:-state}"
    OUT="$CACHE/state/$HOST_NAME-$(date +%Y%m%d-%H%M%S)-$TAG.txt"; mkdir -p "$(dirname "$OUT")"
    { as_root "bash -s" <<EOF
date -u
pgrep -x "$APP_NAME" >/dev/null && echo "app: running" || echo "app: stopped"
launchctl print system/$HELPER_LABEL >/dev/null 2>&1 && echo "helper: loaded" || echo "helper: unloaded"
launchctl print-disabled system | grep -q '"$HELPER_LABEL" => disabled' && echo "helper: disabled" || echo "helper: enabled"
pgrep -f "EDAMAME-Helper/edamame_helper.app" >/dev/null && echo "helper process: running" || echo "helper process: stopped"
pgrep -x edamame_posture >/dev/null && echo "owned posture: running (pid \$(pgrep -x edamame_posture | head -n 1))" || echo "owned posture: stopped"
EOF
      user_bash <<'SCRIPT'
agent_versions
if [ -x "$EDAMAME_CLI_BIN" ]; then show_state; else echo "no lab edamame_cli (push first): daemon state not read"; fi
SCRIPT
    } | tee "$OUT"
    say "recorded to $OUT"
    ;;

  start)
    as_user 'test -f ~/fp-lab/bin/edamame-posture.pkg && test -x ~/fp-lab/bin/edamame_cli' || die "push first"
    # The pkg on the host must be this run's: a broken upload leaves the
    # previous one in place.
    WANT_SHA=$(cut -d' ' -f1 "$BIN_DIR/SHA256" 2>/dev/null) || die "no $BIN_DIR/SHA256 (fetch first)"
    HOST_SHA=$(as_user 'shasum -a 256 ~/fp-lab/bin/edamame-posture.pkg | cut -d" " -f1')
    [[ "$WANT_SHA" == "$HOST_SHA" ]] || die "host pkg $HOST_SHA is not run $RUN_ID's $WANT_SHA (push again)"
    as_root 'test -f /var/root/fp-lab/portal.env' || die "keys first"
    say "recording the released state"
    as_root "bash -s" <<EOF | tee "$CACHE/state/$HOST_NAME-$(date +%Y%m%d-%H%M%S)-pre.txt"
mkdir -p /var/root/fp-lab
{ pgrep -x "$APP_NAME" >/dev/null && echo app=running || echo app=stopped
  launchctl print system/$HELPER_LABEL >/dev/null 2>&1 && echo helper=loaded || echo helper=unloaded
  launchctl print-disabled system | grep -q '"$HELPER_LABEL" => disabled' && echo helper_disabled=yes || echo helper_disabled=no
} > /var/root/fp-lab/pre-state.now
# Once per window: a second start (after a failed one) must not record the
# app it stopped itself as "stopped".
if [ ! -f /var/root/fp-lab/pre-state ]; then
  mv /var/root/fp-lab/pre-state.now /var/root/fp-lab/pre-state
  # The released app's and helper's resources, shown beside the candidate's
  # (daemon_perf): the app carries the UI and its own core, the helper the
  # capture, so context rather than a like-for-like reference.
  ref=""
  for pair in "app:\$(pgrep -x "$APP_NAME" | head -1)" "helper:\$(pgrep -f 'EDAMAME-Helper/edamame_helper.app' | head -1)"; do
    name=\${pair%%:*}; pid=\${pair#*:}
    [ -n "\$pid" ] || continue
    row=\$(ps -o rss=,time=,etime= -p "\$pid" | awk '{printf "\\"rss_mb\\": %d, \\"cpu_time\\": \\"%s\\", \\"uptime\\": \\"%s\\"", \$1/1024, \$2, \$3}')
    ref="\${ref:+\$ref, }\\"\$name\\": {\$row}"
  done
  mkdir -p /Users/$USER_/fp-lab/state && chown $USER_ /Users/$USER_/fp-lab/state
  echo "{\\"what\\": \\"released app and helper\\", \\"processes\\": {\$ref}}" > /Users/$USER_/fp-lab/state/released-perf.json
  chown $USER_ /Users/$USER_/fp-lab/state/released-perf.json
  cat /Users/$USER_/fp-lab/state/released-perf.json
fi
rm -f /var/root/fp-lab/pre-state.now
cat /var/root/fp-lab/pre-state
/usr/sbin/netstat -an -p tcp | grep LISTEN | grep -q '\.40152 ' && echo 'port 40152: listening' || echo 'port 40152: free'
EOF
    # SIGTERM from root, not `osascript ... quit`: Apple Events from an SSH
    # session can raise an Automation consent prompt on the console.
    say "stopping the app"
    as_root "bash -s" <<EOF
pkill -TERM -x "$APP_NAME" 2>/dev/null || true
for _ in \$(seq 1 20); do pgrep -x "$APP_NAME" >/dev/null || break; sleep 1; done
pgrep -x "$APP_NAME" >/dev/null && { pkill -KILL -x "$APP_NAME"; sleep 2; }
pgrep -x "$APP_NAME" >/dev/null && { echo "app still running"; exit 1; }
echo "disabling the helper"
launchctl disable system/$HELPER_LABEL
launchctl bootout system/$HELPER_LABEL 2>/dev/null || true
for _ in \$(seq 1 20); do pgrep -f "EDAMAME-Helper/edamame_helper.app" >/dev/null || break; sleep 1; done
pgrep -f "EDAMAME-Helper/edamame_helper.app" >/dev/null && { echo "helper still running"; exit 1; }
for p in 40151 40152; do
  /usr/sbin/netstat -an -p tcp | grep LISTEN | grep -q "\\.\$p " && { echo "port \$p still held"; exit 1; }
done
echo "app and helper stopped, ports free"
# Root's own posture state (an earlier install's) is saved once per window
# and cleared, so the owned build starts empty, disconnected and touches
# nothing of it. Three places: the defaults domain, the file secret store,
# and the records that outgrew the defaults (2.0.3, Application Support:
# the agentic config with its action history; an r3 window's history was
# still there when r5 started, 2026-10-06).
APPSUP="/var/root/Library/Application Support/edamame_posture"
if [ ! -f /var/root/fp-lab/original/.saved ]; then
  mkdir -p /var/root/fp-lab/original
  defaults export edamame_posture /var/root/fp-lab/original/edamame_posture.plist 2>/dev/null \
    && echo "saved the edamame_posture domain" || echo "no edamame_posture domain"
  [ -d /var/root/.edamame ] && mv /var/root/.edamame /var/root/fp-lab/original/dot-edamame && echo "saved /var/root/.edamame"
  [ -d "\$APPSUP" ] && mv "\$APPSUP" /var/root/fp-lab/original/app-support && echo "saved \$APPSUP"
  touch /var/root/fp-lab/original/.saved
fi
defaults delete edamame_posture 2>/dev/null || true
rm -rf /var/root/.edamame "\$APPSUP"
echo "installing the owned posture"
installer -pkg /Users/$USER_/fp-lab/bin/edamame-posture.pkg -target / | tail -2
codesign -dvv "$POSTURE_BUNDLE/edamame_posture.app" 2>&1 | grep -E "Authority=Developer ID Application|TeamIdentifier" | head -2
echo "starting the owned posture"
HOME=/Users/$USER_ "$POSTURE_LINK" background-start-disconnected --packet-capture --agentic-mode analyze --agentic-provider edamame
EOF
    user_bash <<SCRIPT
echo "owned daemon: \$(wait_rpc $OWNED_VERSION 180)"
SCRIPT
    # The daemon starts without its Portal key and gets it over the RPC, from
    # the 0600 file through stdin: a process listing on macOS prints the
    # environment of a process as well as its arguments, and one put part of
    # the key into a log. Until then the daemon says that it has no key.
    say "handing the Portal key to the owned daemon"
    as_root 'bash -s' <<EOF || die "the owned daemon did not take the Portal key: every finding of the window would be withheld"
set -euo pipefail
taken=\$( (. /var/root/fp-lab/portal.env; printf 'agentic_set_edamame_api_key {"api_key":"%s"}\nexit\n' "\$EDAMAME_LLM_API_KEY") \
  | sudo -H -u $USER_ /Users/$USER_/fp-lab/bin/edamame_cli interactive 2>&1 | grep -c 'Result: true' || true)
[ "\$taken" = 1 ] && echo "Portal key: set"
EOF
    user_bash <<'SCRIPT'
sleep 20
show_state
SCRIPT
    say "Endpoint Security status (daemon log)"
    # The newest posture log only: the directory keeps earlier windows' logs,
    # and a glob-order grep printed an older window's ES line (2026-10-06).
    as_root 'f=$(ls -t /var/log/edamame*/edamame_posture_* /var/root/Library/Logs/edamame*/edamame_posture_* 2>/dev/null | head -n 1); echo "log: $f"; [ -n "$f" ] && grep -hE "ES client creation failed|ES disabled|ES subscribe failed|ES helper|Endpoint Security" "$f" | tail -n 5 || true'
    # The ES client can come up long after the daemon (2026-10-16:
    # 35 min, its Full Disk Access preflight queued behind Gatekeeper's
    # network assessment of the freshly installed binary), while the daemon
    # reports "Disabled" after 200 ms and FIM has already picked the
    # sysinfo/lsof fallback, whose lsof hangs on this host. A window that
    # runs in that state grades file events with no writer (one HIGH on a
    # Claude Code output file in temp). So: wait for the subscription, then
    # restart the file monitor so FIM re-selects Endpoint Security.
    say "waiting for the Endpoint Security client (up to 45 min)"
    as_root 'f=$(ls -t /var/log/edamame*/edamame_posture_* /var/root/Library/Logs/edamame*/edamame_posture_* 2>/dev/null | head -n 1); t0=$(date +%s); while ! grep -q "ES client subscribed" "$f"; do [ $(( $(date +%s) - t0 )) -lt 2700 ] || { echo "ES client not subscribed after 45 min"; exit 1; }; sleep 15; done; echo "ES client subscribed after $(( $(date +%s) - t0 )) s"' || die "Endpoint Security never came up: the window would grade file events without a writer"
    # FIM picked its source when it started: on Endpoint Security already
    # (the usual case) nothing to do; else restart the monitor now that the
    # client is up. `start_file_monitor` takes the custom paths (none).
    if as_root 'f=$(ls -t /var/log/edamame*/edamame_posture_* /var/root/Library/Logs/edamame*/edamame_posture_* 2>/dev/null | head -n 1); grep -q "FIM: Endpoint Security is the event source" "$f"'; then
      say "FIM is on Endpoint Security"
    else
      say "FIM started before the ES client: restarting the file monitor"
      user_bash <<'SCRIPT'
timeout 60 edamame_cli rpc stop_file_monitor >/dev/null 2>&1 || echo "rpc stop_file_monitor failed"; sleep 3
timeout 60 edamame_cli rpc start_file_monitor '[[]]' >/dev/null 2>&1 || echo "rpc start_file_monitor failed"
for _ in $(seq 1 20); do timeout 60 edamame_cli rpc get_file_monitor_status 2>/dev/null | grep -q '"is_monitoring": true' && break; sleep 3; done
timeout 60 edamame_cli rpc get_file_monitor_status 2>/dev/null | grep -oE '"is_monitoring": [a-z]+'
SCRIPT
      as_root 'f=$(ls -t /var/log/edamame*/edamame_posture_* /var/root/Library/Logs/edamame*/edamame_posture_* 2>/dev/null | head -n 1); grep -q "FIM: Endpoint Security is the event source" "$f" && grep -h "FIM: Endpoint Security is the event source" "$f" | tail -n 1 | cut -c1-160 || { echo "FIM is not on Endpoint Security"; exit 1; }' || die "FIM did not re-select Endpoint Security"
    fi
    ;;

  status)
    as_root "cat /var/root/fp-lab/pre-state 2>/dev/null; pgrep -x '$APP_NAME' >/dev/null && echo 'app: RUNNING' || echo 'app: stopped'; pgrep -f 'EDAMAME-Helper/edamame_helper.app' >/dev/null && echo 'helper: RUNNING' || echo 'helper: stopped'; pgrep -l edamame_posture | head -3"
    user_bash <<'SCRIPT'
show_state
SCRIPT
    ;;

  run)
    NAME="$HOST_NAME-$(date +%Y%m%d-%H%M%S)"
    ARGS=""; for a in "$@"; do ARGS="$ARGS $(printf '%q' "$a")"; done
    # Only in an open window (helper disabled, app stopped, owned posture
    # up): after a failed start the runner's preflight was the only guard
    # (2026-10-09).
    as_root "launchctl print-disabled system | grep -q '\"$HELPER_LABEL\" => disabled' && ! pgrep -x '$APP_NAME' >/dev/null && pgrep -x edamame_posture >/dev/null" \
      || die "no lab window (helper enabled, app running or no owned posture): run start first"
    user_bash <<SCRIPT
set -a; . ~/fp-lab/secrets/providers.env; set +a
export FP_LAB_LAN_SSH_HOST=${FP_LAB_LAN_SSH_HOST:-}
cd ~/fp-lab/harness
nohup python3 tests/fp_lab/run_fp_lab.py run --out ~/fp-lab/runs/$NAME \\
  --expect-core-version $OWNED_VERSION --set-adjudication auto \\
  --perf-reference ~/fp-lab/state/released-perf.json $ARGS \\
  > ~/fp-lab/runs/$NAME.log 2>&1 < /dev/null &
sleep 3; echo "started $NAME"; tail -n 5 ~/fp-lab/runs/$NAME.log
SCRIPT
    echo "$NAME"
    ;;

  wait)
    NAME="${1:?run name}"
    # probe <cmd>: the remote command's own status. ssh's failure (255, a
    # dropped link) is retried for up to 30 minutes, never read as the
    # runner's: it used to end wait with "runner exited" (2026-10-11).
    probe() {
      local rc tries=0
      while :; do
        as_user "$1" && return 0 || rc=$?
        [ "$rc" -ne 255 ] && return "$rc"
        tries=$((tries + 1))
        [ "$tries" -le 30 ] || die "host unreachable for 30 minutes while waiting for $NAME"
        echo "host unreachable ($tries), retrying" >&2
        sleep 60
      done
    }
    SUMMARY=""
    while :; do
      if probe "test -f ~/fp-lab/runs/$NAME/summary.md"; then
        SUMMARY=$(probe "cat ~/fp-lab/runs/$NAME/summary.md") || true
        printf '%s\n' "$SUMMARY"; break
      fi
      # [r]: keeps the remote shell's own command line from matching.
      if ! probe "pgrep -f '[r]un_fp_lab.py run --out .*/$NAME' >/dev/null"; then
        probe "test -f ~/fp-lab/runs/$NAME/summary.md" && continue
        probe "tail -n 40 ~/fp-lab/runs/$NAME.log" || true; die "runner exited without a summary"
      fi
      probe "tail -n 2 ~/fp-lab/runs/$NAME.log" || true
      sleep 60
    done
    leg_verdict "$NAME" "$SUMMARY"
    ;;

  collect)
    NAME="${1:?run name}"
    DEST="$CACHE/runs/$NAME"; mkdir -p "$DEST"
    as_user "tar -C ~/fp-lab/runs -cf - $NAME $NAME.log" | tar -C "$CACHE/runs" -xf -
    mv "$CACHE/runs/$NAME.log" "$DEST/run.log" 2>/dev/null || true
    python3 "$HERE/run_fp_lab.py" shape "$DEST" \
      --corpus-tool "$WORKSPACE/edamame_core/tools/fp_corpus_from_export.sh" || true
    python3 "$HERE/run_fp_lab.py" summarize "$DEST" >/dev/null || true
    say "artifacts in $DEST"
    ;;

  stop)
    as_root "bash -s" <<EOF
echo "stopping the owned posture"
HOME=/Users/$USER_ "$POSTURE_LINK" background-stop >/dev/null 2>&1 || true
for _ in \$(seq 1 20); do pgrep -f "EDAMAME-Posture/edamame_posture.app" >/dev/null || break; sleep 1; done
pkill -f "EDAMAME-Posture/edamame_posture.app" 2>/dev/null || true
# The app must not start while the lab daemon still holds its ports: it then
# skips its MCP server until restarted ("held by another EDAMAME core"), and
# the port check below passed on the daemon's listener (2026-10-13).
for _ in \$(seq 1 30); do pgrep -f "EDAMAME-Posture/edamame_posture.app" >/dev/null || break; sleep 1; done
pkill -KILL -f "EDAMAME-Posture/edamame_posture.app" 2>/dev/null || true
for _ in \$(seq 1 30); do
  /usr/sbin/netstat -an -p tcp | grep LISTEN | grep -qE "\.(40152|3000) " || break
  sleep 1
done
echo "removing the owned posture"
if [ -L "$POSTURE_LINK" ] && readlink "$POSTURE_LINK" | grep -q "EDAMAME-Posture"; then rm -f "$POSTURE_LINK"; fi
rm -rf "$POSTURE_BUNDLE"
for id in \$(pkgutil --pkgs | grep -i "edamame.*posture"); do pkgutil --forget "\$id" >/dev/null && echo "forgot \$id"; done
# Root's posture state back exactly as saved; the lab's own goes.
if [ -f /var/root/fp-lab/original/.saved ]; then
  ts=\$(date +%Y%m%d%H%M%S); mkdir -p /var/root/fp-lab/lab-state-\$ts
  defaults export edamame_posture /var/root/fp-lab/lab-state-\$ts/edamame_posture.plist 2>/dev/null || true
  [ -d /var/root/.edamame ] && mv /var/root/.edamame /var/root/fp-lab/lab-state-\$ts/dot-edamame
  APPSUP="/var/root/Library/Application Support/edamame_posture"
  [ -d "\$APPSUP" ] && mv "\$APPSUP" /var/root/fp-lab/lab-state-\$ts/app-support
  defaults delete edamame_posture 2>/dev/null || true
  if [ -f /var/root/fp-lab/original/edamame_posture.plist ]; then
    defaults import edamame_posture /var/root/fp-lab/original/edamame_posture.plist && echo "restored the edamame_posture domain"
  fi
  [ -d /var/root/fp-lab/original/dot-edamame ] && mv /var/root/fp-lab/original/dot-edamame /var/root/.edamame && echo "restored /var/root/.edamame"
  [ -d /var/root/fp-lab/original/app-support ] && mv /var/root/fp-lab/original/app-support "\$APPSUP" && echo "restored \$APPSUP"
  mv /var/root/fp-lab/original /var/root/fp-lab/restored-\$ts
fi
echo "re-enabling the helper"
launchctl enable system/$HELPER_LABEL
launchctl bootstrap system "$HELPER_PLIST" 2>/dev/null || launchctl kickstart -k system/$HELPER_LABEL 2>/dev/null || true
for _ in \$(seq 1 30); do pgrep -f "EDAMAME-Helper/edamame_helper.app" >/dev/null && break; sleep 1; done
pgrep -f "EDAMAME-Helper/edamame_helper.app" >/dev/null && echo "helper: running" || echo "helper: NOT RUNNING"
echo "relaunching the app in the console session"
uid=\$(id -u $USER_)
# The app inherits this environment through open(1): \`sudo -u\` alone keeps
# root's HOME, and an app started with HOME=/var/root reads its records and
# secrets under root's home -- it came up signed out of the Hub and the
# Portal with protection off after every window (2026-10-05..07).
launchctl asuser "\$uid" sudo -H -u $USER_ /usr/bin/env HOME=/Users/$USER_ USER=$USER_ LOGNAME=$USER_ /usr/bin/open -a "$APP_NAME" || echo "open failed (no console session?)"
for _ in \$(seq 1 60); do pgrep -x "$APP_NAME" >/dev/null && break; sleep 1; done
pgrep -x "$APP_NAME" >/dev/null && echo "app: running" || echo "app: NOT RUNNING"
app_home=\$(ps -E -p "\$(pgrep -x "$APP_NAME" | head -n 1)" -o command= 2>/dev/null | tr ' ' '\\n' | sed -n 's/^HOME=//p' | head -n 1)
[ "\$app_home" = "/Users/$USER_" ] && echo "app HOME: \$app_home" || echo "app HOME: \${app_home:-unknown} (WRONG: expected /Users/$USER_; quit and relaunch it from the console session)"
# The listener must be the app itself: any EDAMAME core answers on 40152.
app_pid=\$(pgrep -x "$APP_NAME" | head -n 1)
# netstat, never lsof (header): the listener pid is not read, only that the port is held after the app came up.
for _ in \$(seq 1 60); do /usr/sbin/netstat -an -p tcp | grep LISTEN | grep -q "\\.40152 " && break; sleep 2; done
/usr/sbin/netstat -an -p tcp | grep LISTEN | grep -q "\\.40152 " && echo 'port 40152: listening (app started)' || echo 'port 40152: NOT LISTENING'
/usr/sbin/netstat -an -p tcp | grep LISTEN | grep -q "\\.3000 " && echo 'MCP 3000: listening' || echo 'MCP 3000: not listening (off by configuration, or not yet up)'
echo "deleting the lab keys"
rm -f /var/root/fp-lab/portal.env
mv /var/root/fp-lab/pre-state /var/root/fp-lab/pre-state.done 2>/dev/null || true
EOF
    as_user 'rm -f ~/fp-lab/secrets/*.env; ls ~/fp-lab/secrets'
    ;;

  *) die "unknown command $CMD" ;;
esac
