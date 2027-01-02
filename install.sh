#!/bin/sh
# shellcheck disable=SC3043  # `local` is not POSIX, but every sh this installer runs under has it: dash, bash (macOS /bin/sh) and busybox ash
# EDAMAME Posture Installer
# Usage: curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- [OPTIONS]

# This script is piped to sh while it downloads. What it does is in one
# function, edamame_install_main, which the last line calls: a copy that was
# cut on its way does nothing. The shell reports a cut inside a function
# itself; this trap reports a cut between two of them, which would otherwise
# end without a word and with status 0.
EDAMAME_INSTALL_STARTED="false"
edamame_install_ended() {
    _ended_status=$?
    if [ "$EDAMAME_INSTALL_STARTED" != "true" ]; then
        printf '%s\n' "[ERROR] This copy of the EDAMAME Posture installer is not complete (the download was cut). Nothing was installed or changed: run it again." >&2
        exit 1
    fi
    exit "$_ended_status"
}
if [ "${EDAMAME_INSTALL_SH_LIB:-}" != "1" ]; then
    trap 'edamame_install_ended' EXIT
fi

# Connection & Device Options:
#   --user USER                    EDAMAME Hub username
#   --domain DOMAIN                EDAMAME Hub domain
#   --pin PIN                      EDAMAME Hub PIN (visible in the process list:
#                                  prefer EDAMAME_PIN or --pin-file)
#   --pin-file PATH                Read the Hub PIN from a file (keep it 0600)
#   --device-id ID                 Device identifier (e.g., ci-runner-123).
#                                  On a shared host with one systemd unit,
#                                  a device-id-only mismatch does not restart
#                                  an already-connected daemon (user/domain match).
#
# Network Monitoring & Enforcement:
#   --start-lanscan                Pass --network-scan to daemon (LAN device discovery)
#   --start-capture                Pass --packet-capture to daemon (traffic capture)
#   --whitelist NAME               Whitelist name (e.g., github_ubuntu)
#   --fail-on-whitelist            Pass --fail-on-whitelist (exit on whitelist violations)
#   --fail-on-blacklist            Pass --fail-on-blacklist (exit on blacklisted IPs)
#   --fail-on-findings             Pass --fail-on-findings (exit on vulnerability findings)
#   --cancel-on-violation          Pass --cancel-on-violation (cancel pipeline on violations)
#   --include-local-traffic        Pass --include-local-traffic (include local traffic)
#
# AI Assistant Options:
#   --agentic-mode MODE            AI mode: auto, analyze, off, or disabled (default: disabled)
#                                  off turns the Assistant and both detection
#                                  engines off; disabled leaves them as last set
#   --agentic-provider PROVIDER    LLM provider: edamame (recommended), claude, openai, ollama,
#                                  bedrock (Amazon Bedrock API key; needs --llm-region and --llm-model),
#                                  mistral (Mistral AI API key; --llm-model optional)
#   --agentic-interval SECONDS     AI processing interval in seconds (default: 3600)
#   --llm-api-key KEY              LLM API key (overrides EDAMAME_LLM_API_KEY)
#   --llm-base-url URL             Ollama base URL, or an alternative endpoint for
#                                  claude/openai (overrides EDAMAME_LLM_BASE_URL)
#   --llm-model MODEL              Model for claude/openai/ollama/bedrock/mistral (overrides EDAMAME_LLM_MODEL)
#   --llm-region REGION            AWS region of a Bedrock API key (overrides EDAMAME_LLM_REGION)
#   --slack-bot-token TOKEN        Slack bot token
#   --slack-actions-channel ID     Slack actions channel ID
#   --slack-escalations-channel ID Slack escalations channel ID
#
# Agent Kill Switch Options (edamame_posture 2.4.1 and later):
#   --agent-kill-switch-policy MODE   off, warn, enforce or quarantine: stop an AI
#                                  agent's own processes when the organization's
#                                  AI policy fails on this device because of that
#                                  agent. quarantine (edamame_posture 2.4.2 and
#                                  later) also makes the agent's own programs
#                                  non-runnable until the policy passes again
#   --agent-kill-switch-attacks MODE  off, warn or enforce: stop the AI agent a
#                                  confirmed Critical attack pattern finding is
#                                  attributed to
#                                  warn reports what would be stopped and stops
#                                  nothing. An option that is not given leaves the
#                                  current setting as it is (off on a new install).
#                                  The agent is stopped; the daemon and a CI job go
#                                  on (--cancel-on-violation cancels the pipeline
#                                  instead; both can be given).
#
# AI Details Option (edamame_posture 2.4.3 and later):
#   --export-ai-details CATEGORIES  Which details of the AI checks a connected
#                                  daemon shares with the EDAMAME Hub: a
#                                  comma-separated list of agents, mcp, programs,
#                                  folders (the names of the folders each agent
#                                  used), secrets, findings. Never the content of
#                                  a file. Not given: the current setting stays
#                                  (nothing on a new install). none removes it.
#
# Network Address Names Option (edamame_posture 2.4.3 and later):
#   --name-lookup WHO              Who the capture asks for the names of the
#                                  network addresses that no TLS handshake or DNS
#                                  answer named: public (Google, Cloudflare and
#                                  Quad9), system (this computer's own DNS
#                                  servers, and no other) or none (nobody). Not
#                                  given: the current setting stays (public on a
#                                  new install).
#
# Usage Statistics and Crash Reports Options (edamame_posture 2.4.3 and later):
#   --no-usage-statistics          Send no usage statistics to EDAMAME. The same
#                                  as --usage-statistics off
#   --no-crash-reports             Send no crash or error report to EDAMAME. The
#                                  same as --crash-reports off
#   --usage-statistics on|off      Not given: a service keeps what its
#   --crash-reports on|off         configuration says (both are sent on a new
#                                  install). A daemon started without a service
#                                  (macOS, Windows, binary installs) takes the
#                                  option of the run that starts it. on does not
#                                  turn back on what was turned off elsewhere.
#   EDAMAME_USAGE_STATISTICS=off and EDAMAME_CRASH_REPORTS=off in the environment
#   say the same for the commands this script runs and the daemon it starts.
#
# AI Environment Variables:
#   EDAMAME_LLM_API_KEY            LLM API key for all providers (edamame, claude, openai, bedrock, mistral)
#   EDAMAME_LLM_BASE_URL           Ollama base URL (for agentic-provider=ollama)
#   EDAMAME_LLM_MODEL              Model override for claude/openai/ollama/mistral; required for bedrock
#   EDAMAME_LLM_REGION             AWS region of the Bedrock API key (for agentic-provider=bedrock)
#
# Connection Environment Variables:
#   EDAMAME_PIN                    Hub PIN; preferred over --pin, which any
#                                  local account can read in the process list
#
#   With a managed service (APT/APK), mode, provider, interval and key are
#   written to /etc/edamame_posture.conf (root-only, 0600), which the service
#   reads at every start. Options a re-run leaves out keep their current value
#   there; the key is never printed. Otherwise (binary, .pkg, Homebrew,
#   Chocolatey) the installer starts the daemon with them itself.
#
# Installation Control:
#   --install-dir PATH             Binary install directory (default: /usr/local/bin)
#   --state-file PATH              Write installation state to file (for CI/CD)
#   --force-binary                 Skip package managers, use binary download
#                                  (macOS: the PKG, never Homebrew; macOS has no
#                                  usable raw binary)
#   --debug-build                  Download debug binaries (implies --force-binary;
#                                  macOS: the debug PKG)
#   --version VERSION              Install this release (X.Y.Z), by its tag, even
#                                  one not published yet (a prerelease): the APT or
#                                  APK package of that version, else its binary;
#                                  macOS its PKG, Windows its binary (never Homebrew
#                                  or Chocolatey, which serve their own version).
#                                  An installed copy of another version is
#                                  replaced, and the installed version is checked.
#                                  Without it: the latest published release
#                                  (never a draft or a prerelease).
#
# Examples:
#
#   Basic installation (the PIN in the environment, off the process list):
#     export EDAMAME_PIN=123456
#     curl -sSf https://raw.githubusercontent.com/.../install.sh | sh -s -- \
#       --user myuser --domain example.com
#
#   CI/CD with network monitoring (EDAMAME_PIN exported from a secret):
#     curl -sSf https://raw.githubusercontent.com/.../install.sh | sh -s -- \
#       --user $USER --domain $DOMAIN \
#       --device-id "ci-runner-${RUN_ID}" \
#       --start-lanscan --start-capture \
#       --whitelist github_ubuntu --fail-on-whitelist
#
#   AI Assistant with EDAMAME Portal LLM (recommended for headless):
#     export EDAMAME_PIN=123456 EDAMAME_LLM_API_KEY="edm_live_..."
#     curl -sSf https://raw.githubusercontent.com/.../install.sh | sh -s -- \
#       --user myuser --domain example.com \
#       --agentic-mode auto --agentic-provider edamame \
#       --start-lanscan --start-capture --whitelist builder
#
#   AI Assistant with Claude:
#     export EDAMAME_PIN=123456 EDAMAME_LLM_API_KEY="sk-ant-..."
#     curl -sSf https://raw.githubusercontent.com/.../install.sh | sh -s -- \
#       --user myuser --domain example.com \
#       --agentic-mode auto --agentic-provider claude \
#       --start-lanscan --start-capture --whitelist builder

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color
# POSIX-safe way to represent a non-breaking space (0xC2 0xA0 in UTF-8)
NBSP_CHAR="$(printf '\302\240')"

info() {
    printf "${GREEN}[INFO]${NC} %s\n" "$1"
}

warn() {
    printf "${YELLOW}[WARN]${NC} %s\n" "$1"
}

error() {
    printf "${RED}[ERROR]${NC} %s\n" "$1"
    exit 1
}

# The daemon answers root and the administrators of the computer: an account
# that only may use sudo asks through it.
show_daemon_status() {
    local binary="$1"
    info "Daemon status:"
    set +e  # Temporarily disable exit on error
    STATUS=$($SUDO "$binary" status 2>&1)
    STATUS_EXIT=$?
    set -e  # Re-enable exit on error
    if [ $STATUS_EXIT -ne 0 ]; then
        warn "Failed to get daemon status (exit code: $STATUS_EXIT)"
    else
        echo "$STATUS" | while IFS= read -r line; do
            info "  $line"
        done
    fi
}

# Decide whether a running daemon can be reused.
# Sets CREDENTIALS_MATCH to "true"|"false".
#
# Matching user + domain is enough -- Hub connection need NOT be true yet.
# Shared multi-worker hosts (e.g. the Linux Azure runner with four
# actions-runner* workers) run a single systemd edamame_posture.service.
# Concurrent CI jobs each pass a distinct --device-id (github.run_id plus
# a timestamp suffix from the action). Restarting solely because the
# daemon is still connecting (or for a device-id-only mismatch) steals
# the Hub device identity from sibling jobs and can leave wait-for-
# connection stuck for hours while workers thrash the unit.
credentials_match_for_reuse() {
    _is_connected="$1"
    _running_user="$2"
    _running_domain="$3"
    _running_device_id="$4"
    _config_user="$5"
    _config_domain="$6"
    _config_device_id="$7"

    CREDENTIALS_MATCH="false"
    if [ -n "$_running_user" ] && [ -n "$_running_domain" ] && \
       [ -n "$_config_user" ] && [ -n "$_config_domain" ] && \
       [ "$_running_user" = "$_config_user" ] && \
       [ "$_running_domain" = "$_config_domain" ]; then
        CREDENTIALS_MATCH="true"
        if [ "$_is_connected" != "true" ]; then
            warn "Daemon not yet connected to Hub (user/domain match); reusing anyway"
            warn "Shared hosts must not restart a mid-connect daemon for sibling jobs"
        fi
        if [ -n "$_config_device_id" ] && [ -n "$_running_device_id" ] && \
           [ "$_running_device_id" != "$_config_device_id" ]; then
            warn "Device ID differs (running=$_running_device_id, requested=$_config_device_id)"
            warn "Reusing daemon (user/domain match); not restarting for device-id-only change"
            warn "Shared hosts own one Hub device identity while the systemd unit is up"
        fi
    fi
}

# Confirm the daemon answering RPC is the one we just configured.
#
# `status`, `wait-for-connection` and `edamame_cli rpc` all talk to whichever
# process owns the local RPC port -- not necessarily the service this script
# manages. A second edamame_posture (a hand-started foreground daemon, a
# leftover from a build tree, a container sharing the host netns) that grabbed
# the port first keeps answering with ITS identity, so the service can be
# perfectly healthy while every subsequent command reports someone else's
# credentials and a Hub error that makes no sense for this machine.
#
# Diagnose only. Killing the other process is not this installer's call: on a
# shared host it may belong to a live job, and on a workstation it may be an
# operator's deliberate foreground run.
verify_rpc_responder_identity() {
    [ -n "${CONFIG_USER:-}" ] && [ -n "${CONFIG_DOMAIN:-}" ] || return 0
    [ -n "${RESOLVED_BINARY_PATH:-}" ] || return 0

    _vri_status=$($SUDO "$RESOLVED_BINARY_PATH" status 2>/dev/null) || return 0
    _vri_user=$(echo "$_vri_status" | grep "Connected user:" | sed 's/.*Connected user: //' | tr -d ' ')
    _vri_domain=$(echo "$_vri_status" | grep "Connected domain:" | sed 's/.*Connected domain: //' | tr -d ' ')

    # Empty means still connecting -- that is the normal post-restart state.
    [ -n "$_vri_user" ] || return 0
    if [ "$_vri_user" = "$CONFIG_USER" ] && [ "$_vri_domain" = "$CONFIG_DOMAIN" ]; then
        return 0
    fi

    warn "RPC is answered by a daemon with a different identity than configured"
    warn "  configured: user=$CONFIG_USER domain=$CONFIG_DOMAIN"
    warn "  answering:  user=$_vri_user domain=$_vri_domain"

    _vri_main=""
    if command -v systemctl >/dev/null 2>&1 && systemd_available; then
        _vri_main=$(systemctl show edamame_posture.service --property=MainPID 2>/dev/null \
            | sed 's/^MainPID=//' | tr -d ' ')
    fi
    for _vri_pid in $(pgrep -x edamame_posture 2>/dev/null); do
        [ "$_vri_pid" = "$_vri_main" ] && continue
        _vri_exe=$($SUDO readlink -f "/proc/$_vri_pid/exe" 2>/dev/null || echo "?")
        warn "  other daemon running: pid=$_vri_pid exe=$_vri_exe"
    done
    [ -n "$_vri_main" ] && [ "$_vri_main" != "0" ] && \
        warn "  managed service MainPID=$_vri_main"
    warn "Stop the other daemon so this service owns the RPC port, then re-run."
}

now_epoch() {
    date +%s 2>/dev/null || echo ""
}

# Epoch seconds of a file's last modification; empty when unavailable.
# The existence guard matters: GNU stat reads `-f` as --file-system, so
# probing a missing file with the BSD form would report the filesystem
# instead of failing.
file_mtime_epoch() {
    [ -e "$1" ] || { echo ""; return 0; }
    stat -c %Y "$1" 2>/dev/null && return 0   # GNU coreutils
    stat -f %m "$1" 2>/dev/null && return 0   # BSD / macOS
    if [ -n "${SUDO:-}" ]; then
        $SUDO stat -c %Y "$1" 2>/dev/null && return 0
    fi
    echo ""
}

# Elapsed seconds since a pid started, across procps and BSD ps.
proc_elapsed_secs() {
    _pes_val=$(ps -o etimes= -p "$1" 2>/dev/null | tr -d ' ')
    case "$_pes_val" in
        ''|*[!0-9]*) ;;
        *) echo "$_pes_val"; return 0 ;;
    esac
    # BSD ps has no etimes; parse etime's [[DD-]HH:]MM:SS form.
    _pes_val=$(ps -o etime= -p "$1" 2>/dev/null | tr -d ' ')
    [ -n "$_pes_val" ] || { echo ""; return 0; }
    echo "$_pes_val" | awk -F'[-:]' '{
        if (NF == 4)      print (($1*24 + $2)*60 + $3)*60 + $4
        else if (NF == 3) print ($1*60 + $2)*60 + $3
        else if (NF == 2) print $1*60 + $2
        else              print ""
    }'
}

# Epoch seconds at which the running daemon process started; empty when no
# daemon is running or the start time cannot be determined. On Linux the
# /proc/<pid> directory carries the process start time, which works for
# systemd-managed and manually launched daemons alike; elsewhere derive it
# from the process' elapsed time.
daemon_start_epoch() {
    _dse_pid=""
    if command -v systemctl >/dev/null 2>&1 && systemd_available; then
        _dse_pid=$(systemctl show edamame_posture.service --property=MainPID 2>/dev/null \
            | sed 's/^MainPID=//' | tr -d ' ')
    fi
    if [ -z "$_dse_pid" ] || [ "$_dse_pid" = "0" ]; then
        _dse_pid=$(pgrep -x edamame_posture 2>/dev/null | head -n 1)
    fi
    if [ -z "$_dse_pid" ]; then
        echo ""
        return 0
    fi
    if [ -d "/proc/$_dse_pid" ]; then
        stat -c %Y "/proc/$_dse_pid" 2>/dev/null && return 0
    fi
    _dse_elapsed=$(proc_elapsed_secs "$_dse_pid")
    _dse_now=$(now_epoch)
    if [ -n "$_dse_elapsed" ] && [ -n "$_dse_now" ]; then
        echo $((_dse_now - _dse_elapsed))
    else
        echo ""
    fi
}

# Seconds the running daemon has been up; empty when that cannot be determined.
daemon_uptime_secs() {
    _dus_start=$(daemon_start_epoch)
    _dus_now=$(now_epoch)
    if [ -n "$_dus_start" ] && [ -n "$_dus_now" ]; then
        echo $((_dus_now - _dus_start))
    else
        echo ""
    fi
}

# How long a daemon may sit unconnected before we call it stuck rather than
# slow. Restarting early is the expensive mistake: on a shared host it steals
# the Hub device identity from every sibling job mid-connect, and the Hub's own
# device propagation race (NonExistentDevice) resolves on its own, which is why
# the action retries it rather than treating it as fatal.
#
# The bound therefore sits above the slowest legitimate connect we know of: on
# Windows the initial blocking LAN scan sweeps ~1020 RFC1918 gateway candidates
# before connect_domain() runs, which is why the action allows 1800s there.
midconnect_max_wait() {
    echo "${EDAMAME_MIDCONNECT_MAX_WAIT:-1800}"
}

# True (0) when the running daemon has been trying to connect for longer than
# that bound. Sets REUSE_UPTIME for the caller's message. An unknown uptime
# means reuse: on a shared host an unnecessary restart is worse than a job
# that waits.
reuse_window_exhausted() {
    REUSE_UPTIME=$(daemon_uptime_secs)
    [ -n "$REUSE_UPTIME" ] || return 1
    [ "$REUSE_UPTIME" -gt "$(midconnect_max_wait)" ]
}

# Decide, without live status credentials, whether the running daemon can
# possibly be operating under the requested user/domain.
#
# `status` reports empty credentials both when the daemon is mid-connect and
# when it was started with no credentials at all (the ephemeral-runner case:
# the package postinst brings the unit up against a default conf before the
# installer writes any). Those two states are indistinguishable from status
# alone, so decide on provenance instead: the daemon holds the requested
# credentials only if they were already on disk BEFORE this installer run
# touched the conf, AND the process started AFTER that file was written.
#
# Reads PRE_CONF_USER / PRE_CONF_DOMAIN / PRE_CONF_MTIME, captured by
# configure_service() before it rewrites the conf.
daemon_has_requested_credentials() {
    DAEMON_HAS_CREDENTIALS="false"
    DAEMON_CREDENTIALS_REASON=""
    DAEMON_UPTIME_WITH_CREDENTIALS=""

    if [ -z "${PRE_CONF_USER:-}" ] || [ -z "${PRE_CONF_DOMAIN:-}" ]; then
        DAEMON_CREDENTIALS_REASON="no credentials were on disk before this run"
        return 0
    fi
    if [ "$PRE_CONF_USER" != "$CONFIG_USER" ] || [ "$PRE_CONF_DOMAIN" != "$CONFIG_DOMAIN" ]; then
        DAEMON_CREDENTIALS_REASON="on-disk credentials differed (was user=${PRE_CONF_USER} domain=${PRE_CONF_DOMAIN})"
        return 0
    fi

    _dhrc_start=$(daemon_start_epoch)
    if [ -z "$_dhrc_start" ] || [ -z "${PRE_CONF_MTIME:-}" ]; then
        DAEMON_CREDENTIALS_REASON="daemon start time or conf mtime unavailable"
        return 0
    fi
    if [ "$_dhrc_start" -lt "$PRE_CONF_MTIME" ]; then
        DAEMON_CREDENTIALS_REASON="daemon started $((PRE_CONF_MTIME - _dhrc_start))s before those credentials were written"
        return 0
    fi

    _dhrc_now=$(now_epoch)
    if [ -n "$_dhrc_now" ]; then
        DAEMON_UPTIME_WITH_CREDENTIALS=$((_dhrc_now - _dhrc_start))
    fi
    DAEMON_HAS_CREDENTIALS="true"
    DAEMON_CREDENTIALS_REASON="daemon started $((_dhrc_start - PRE_CONF_MTIME))s after the matching credentials were written"
    return 0
}

# Serialize the snapshot -> write -> decide -> restart critical section.
#
# A shared host (e.g. the Linux Azure runner with four actions-runner*
# workers) has a single systemd unit but many concurrent installer runs.
# Without a lock, two workers can each observe a pre-credential daemon and
# each restart it, thrash-killing the other's Hub connect. With the lock,
# the first worker restarts and the rest observe a daemon that now postdates
# the conf, so they reuse it.
EDAMAME_INSTALL_LOCK="${EDAMAME_INSTALL_LOCK:-/var/lock/edamame_posture_install.lock}"
INSTALL_LOCK_HELD="false"

acquire_install_lock() {
    INSTALL_LOCK_HELD="false"
    command -v flock >/dev/null 2>&1 || return 0

    _lock_dir=$(dirname "$EDAMAME_INSTALL_LOCK")
    [ -d "$_lock_dir" ] || $SUDO mkdir -p "$_lock_dir" 2>/dev/null || return 0
    # Everybody may write in this folder on Debian and Ubuntu. The file is made
    # only when nothing has its name (`set -C`), so that a link somebody left
    # there is not followed.
    if [ ! -e "$EDAMAME_INSTALL_LOCK" ]; then
        # shellcheck disable=SC2016
        _lock_make='set -C; umask 022; : >"$1"'
        sh -c "$_lock_make" sh "$EDAMAME_INSTALL_LOCK" 2>/dev/null ||
            $SUDO sh -c "$_lock_make" sh "$EDAMAME_INSTALL_LOCK" 2>/dev/null || true
    fi
    if [ -L "$EDAMAME_INSTALL_LOCK" ] || { [ -e "$EDAMAME_INSTALL_LOCK" ] && [ ! -f "$EDAMAME_INSTALL_LOCK" ]; }; then
        warn "$EDAMAME_INSTALL_LOCK is not a file; continuing without a lock"
        return 0
    fi
    # Opened for reading, which is enough for a lock: for writing, the system
    # refuses even root a file that another user made in such a folder. Only
    # once it is known to be readable: a failing `exec` redirection terminates
    # a non-interactive POSIX shell outright.
    [ -r "$EDAMAME_INSTALL_LOCK" ] || return 0
    exec 9<"$EDAMAME_INSTALL_LOCK"

    # Tried once a second: the flock of Alpine has no option to wait.
    _lock_tries="${EDAMAME_INSTALL_LOCK_WAIT:-300}"
    until flock -n 9 2>/dev/null; do
        if [ "$_lock_tries" -le 0 ]; then
            warn "Timed out waiting for $EDAMAME_INSTALL_LOCK; continuing without it"
            exec 9<&-
            return 0
        fi
        _lock_tries=$((_lock_tries - 1))
        sleep 1
    done
    INSTALL_LOCK_HELD="true"
    return 0
}

release_install_lock() {
    [ "${INSTALL_LOCK_HELD:-false}" = "true" ] || return 0
    flock -u 9 2>/dev/null || true
    exec 9>&-
    INSTALL_LOCK_HELD="false"
}

# Wait for daemon to be ready (responsive) after service start
# Returns 0 if daemon is ready, 1 if timeout
# True when the posture binary reads the Hub PIN from EDAMAME_PIN, i.e. it
# is 2.0.2 or later (the release that added --pin-file to `start`).
binary_reads_pin_env() {
    "$1" start --help 2>&1 | grep -q -- '--pin-file'
}

# True for a mode of the agent kill switch, either trigger.
agent_kill_switch_mode_valid() {
    case "$1" in
        off|warn|enforce) return 0 ;;
        *) return 1 ;;
    esac
}

# True for a mode of the policy trigger, which also takes quarantine.
agent_kill_switch_policy_mode_valid() {
    [ "$1" = "quarantine" ] || agent_kill_switch_mode_valid "$1"
}

# True for what --export-ai-details takes: none, or a comma-separated list of
# the categories of the AI details.
ai_details_valid() {
    [ -n "$1" ] || return 1
    [ "$1" != "none" ] || return 0
    _adv_rest="$1,"
    while [ -n "$_adv_rest" ]; do
        case "${_adv_rest%%,*}" in
            agents|mcp|programs|folders|secrets|findings) ;;
            *) return 1 ;;
        esac
        _adv_rest="${_adv_rest#*,}"
    done
    return 0
}

# True when the posture binary takes --export-ai-details (2.4.3 or later).
binary_has_ai_details() {
    "$1" background-start-disconnected --help 2>&1 | grep -q -- '--export-ai-details'
}

# True for what --name-lookup takes.
name_lookup_valid() {
    case "$1" in
        public|system|none) return 0 ;;
        *) return 1 ;;
    esac
}

# True when the posture binary takes --name-lookup (2.4.3 or later).
binary_has_name_lookup() {
    "$1" background-start-disconnected --help 2>&1 | grep -q -- '--name-lookup'
}

# on or off for what --usage-statistics and --crash-reports take, and the keys
# of the same name in the service configuration; fails for anything else.
on_or_off() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" in
        on|true|yes|1) echo "on" ;;
        off|false|no|0) echo "off" ;;
        *) return 1 ;;
    esac
}

# True when the posture binary takes --no-usage-statistics and
# --no-crash-reports (2.4.3 or later).
binary_has_report_opt_outs() {
    "$1" background-start-disconnected --help 2>&1 | grep -q -- '--no-usage-statistics'
}

# export_report_opt_outs <conf_file>: what this run or the service
# configuration turns off is off for the posture commands this script runs too
# (each of them starts a core of its own). As in the daemon, a value that is
# neither on nor off counts as off.
export_report_opt_outs() {
    _ero_usage="${CONFIG_USAGE_STATISTICS:-}"
    _ero_crash="${CONFIG_CRASH_REPORTS:-}"
    if [ -f "$1" ]; then
        [ -n "$_ero_usage" ] || _ero_usage=$(conf_yaml_value "$1" usage_statistics)
        [ -n "$_ero_crash" ] || _ero_crash=$(conf_yaml_value "$1" crash_reports)
    fi
    if [ -n "$_ero_usage" ] && [ "$(on_or_off "$_ero_usage" || echo "off")" = "off" ]; then
        export EDAMAME_USAGE_STATISTICS="off"
    fi
    if [ -n "$_ero_crash" ] && [ "$(on_or_off "$_ero_crash" || echo "off")" = "off" ]; then
        export EDAMAME_CRASH_REPORTS="off"
    fi
    return 0
}

# True when this run gave a mode of the agent kill switch.
agent_kill_switch_requested() {
    [ -n "${CONFIG_AGENT_KILL_SWITCH_POLICY:-}" ] || [ -n "${CONFIG_AGENT_KILL_SWITCH_ATTACKS:-}" ]
}

# True when the posture binary has the agent kill switch (2.4.1 or later):
# its start commands list the flag.
binary_has_agent_kill_switch() {
    "$1" background-start-disconnected --help 2>&1 | grep -q -- '--agent-kill-switch-policy'
}

# True when the posture binary can quarantine an agent (2.4.2 or later): it
# has the command that ends every quarantine.
binary_has_agent_quarantine() {
    "$1" agent-quarantine-release-all --help >/dev/null 2>&1
}

# True unless this run asks for a quarantine the installed binary does not
# have. A 2.4.1 service refuses the mode and does not start: this is checked
# before the mode is written anywhere.
agent_quarantine_supported() {
    [ "${CONFIG_AGENT_KILL_SWITCH_POLICY:-}" != "quarantine" ] || binary_has_agent_quarantine "$1"
}

wait_for_daemon_ready() {
    local binary="$1"
    local max_wait="${2:-30}"  # Default 30 seconds timeout
    local wait_interval=2
    local elapsed=0
    
    info "Waiting for daemon to be ready (max ${max_wait}s)..."
    
    while [ $elapsed -lt $max_wait ]; do
        set +e
        $SUDO "$binary" status >/dev/null 2>&1
        STATUS_EXIT=$?
        set -e
        
        if [ $STATUS_EXIT -eq 0 ]; then
            info "Daemon is ready (responsive to status command)"
            return 0
        fi
        
        sleep $wait_interval
        elapsed=$((elapsed + wait_interval))
        info "  Still waiting... (${elapsed}s elapsed)"
    done
    
    warn "Daemon did not become ready within ${max_wait}s"
    return 1
}

detect_platform() {
    local uname_out
    uname_out=$(uname -s 2>/dev/null || echo "unknown")
    case "$uname_out" in
        Linux) echo "linux" ;;
        Darwin) echo "macos" ;;
        MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
        *) echo "unknown" ;;
    esac
}

download_file() {
    # $1 -> url, $2 -> destination
    # Transient failures (a timeout, HTTP 408/429/5xx) are retried: there is
    # no fallback to an older release, so a single 500 from GitHub's release
    # storage used to fail the whole install.
    # BusyBox wget (Alpine) has no retry option, hence the loop there.
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        _dl_try=1
        until wget -q "$1" -O "$2"; do
            [ "$_dl_try" -ge 3 ] && return 1
            _dl_try=$((_dl_try + 1))
            sleep 2
        done
    else
        return 1
    fi
}

version_lt() {
    # returns 0 if $1 < $2
    [ "$1" = "$2" ] && return 1
    local smallest
    smallest=$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)
    [ "$smallest" = "$1" ] && [ "$1" != "$2" ]
}

detect_glibc_version() {
    if command -v getconf >/dev/null 2>&1; then
        getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}'
    else
        echo ""
    fi
}

# Whether libpcap is here under the name Debian gives it.
debian_libpcap_present() {
    if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
        return 0
    fi
    local lib
    for lib in /lib/libpcap.so.0.8 /lib64/libpcap.so.0.8 /usr/lib/libpcap.so.0.8 \
        /usr/lib64/libpcap.so.0.8 /usr/local/lib/libpcap.so.0.8 /usr/local/lib64/libpcap.so.0.8 \
        /lib/*/libpcap.so.0.8 /usr/lib/*/libpcap.so.0.8; do
        if [ -e "$lib" ]; then
            return 0
        fi
    done
    return 1
}

# Whether the program built for glibc can start on this distribution ($ID).
# It asks for libpcap.so.0.8, which is Debian's name for the library: Fedora,
# RHEL, openSUSE and Arch call it libpcap.so.1. On the distributions named
# here it is installed with the program (ensure_linux_runtime_deps).
glibc_program_can_start() {
    case "$ID" in
        "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
            return 0
            ;;
    esac
    debian_libpcap_present
}

# Where a program goes without --install-dir.
default_install_dir() {
    case "$PLATFORM" in
        linux|macos)
            echo "/usr/local/bin"
            ;;
        linux-musl)
            # Earlier runs put the static program in the home folder: a copy
            # that is there is replaced there.
            if [ -f "$HOME/edamame_posture" ]; then
                echo "$HOME"
            else
                echo "/usr/local/bin"
            fi
            ;;
        *)
            echo "$HOME"
            ;;
    esac
}

normalize_cli_option() {
    local value="$1"
    if [ -z "$value" ]; then
        echo ""
        return 0
    fi
    # Strip any leading Unicode non-breaking spaces introduced by copy/paste.
    while [ "${value#"$NBSP_CHAR"}" != "$value" ]; do
        value="${value#"$NBSP_CHAR"}"
    done
    echo "$value"
}

compute_sha256() {
    local file="$1"
    if [ ! -f "$file" ]; then
        echo ""
        return 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
        return 0
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
        return 0
    elif command -v certutil >/dev/null 2>&1; then
        certutil -hashfile "$file" SHA256 2>/dev/null | sed -n '2p' | tr -d '\r ' | tr 'A-F' 'a-f'
        return 0
    fi
    echo ""
    return 1
}

files_have_same_checksum() {
    local file_a="$1"
    local file_b="$2"
    local checksum_a checksum_b

    checksum_a=$(compute_sha256 "$file_a") || checksum_a=""
    checksum_b=$(compute_sha256 "$file_b") || checksum_b=""

    if [ -z "$checksum_a" ] || [ -z "$checksum_b" ]; then
        warn "Unable to compute checksum for comparison; assuming binaries differ."
        return 1
    fi

    [ "$checksum_a" = "$checksum_b" ]
}

get_file_size_bytes() {
    local file="$1"
    if [ ! -f "$file" ]; then
        echo ""
        return 1
    fi
    local size=""
    if command -v stat >/dev/null 2>&1; then
        case "$PLATFORM" in
            macos)
                size=$(stat -f '%z' "$file" 2>/dev/null || true)
                ;;
            *)
                size=$(stat -c '%s' "$file" 2>/dev/null || true)
                ;;
        esac
    fi
    if [ -z "$size" ] && command -v wc >/dev/null 2>&1; then
        size=$(wc -c < "$file" 2>/dev/null | tr -d ' ' || true)
    fi
    printf '%s\n' "$size"
    [ -n "$size" ]
}

get_file_timestamp() {
    local file="$1"
    local type="$2"
    if [ ! -f "$file" ]; then
        echo ""
        return 1
    fi
    local ts=""
    if command -v stat >/dev/null 2>&1; then
        case "$PLATFORM" in
            macos)
                if [ "$type" = "modified" ]; then
                    ts=$(stat -f '%Sm' -t '%Y-%m-%d %H:%M:%S %z' "$file" 2>/dev/null || true)
                else
                    ts=$(stat -f '%SB' -t '%Y-%m-%d %H:%M:%S %z' "$file" 2>/dev/null || true)
                fi
                ;;
            *)
                if [ "$type" = "modified" ]; then
                    ts=$(stat -c '%y' "$file" 2>/dev/null || true)
                else
                    ts=$(stat -c '%w' "$file" 2>/dev/null || true)
                    if [ "$ts" = "-" ]; then
                        ts=""
                    fi
                    if [ -z "$ts" ]; then
                        local epoch=""
                        epoch=$(stat -c '%W' "$file" 2>/dev/null || true)
                        if [ -n "$epoch" ] && [ "$epoch" != "-1" ] && [ "$epoch" != "0" ]; then
                            ts=$(date -d "@$epoch" '+%Y-%m-%d %H:%M:%S %z' 2>/dev/null || true)
                        fi
                    fi
                fi
                ;;
        esac
    fi
    printf '%s\n' "$ts"
    [ -n "$ts" ]
}

log_file_metadata() {
    local file="$1"
    local label="$2"
    local expected_digest="$3"
    if [ -z "$label" ]; then
        label="edamame_posture binary"
    fi
    if [ ! -f "$file" ]; then
        warn "Cannot collect metadata for ${label}: file not found at $file"
        return 1
    fi
    local checksum size modified created
    checksum=$(compute_sha256 "$file" 2>/dev/null || true)
    size=$(get_file_size_bytes "$file" 2>/dev/null || true)
    modified=$(get_file_timestamp "$file" "modified" 2>/dev/null || true)
    created=$(get_file_timestamp "$file" "created" 2>/dev/null || true)
    info "Binary details (${label}):"
    info "  path: $file"
    if [ -n "$size" ]; then
        info "  size: ${size} bytes"
    else
        info "  size: unavailable"
    fi
    if [ -n "$checksum" ]; then
        info "  sha256 (actual): $checksum"
    else
        info "  sha256 (actual): unavailable"
    fi
    if [ -n "$expected_digest" ]; then
        info "  sha256 (expected): $expected_digest"
    fi
    info "  modified: ${modified:-unavailable}"
    info "  created: ${created:-unavailable}"
}

log_core_info_for_binary() {
    local binary="$1"
    local label="$2"
    if [ -z "$label" ]; then
        label="existing binary"
    fi
    if [ ! -x "$binary" ]; then
        warn "Cannot run get-core-info for ${label}: $binary is not executable."
        return 1
    fi
    info "Collecting 'get-core-info' output for ${label}..."
    local output status
    set +e
    output=$("$binary" get-core-info 2>&1)
    status=$?
    set -e
    if [ $status -eq 0 ]; then
        if [ -n "$output" ]; then
            printf '%s\n' "$output" | while IFS= read -r line; do
                info "  $line"
            done
        else
            info "  (no output)"
        fi
    else
        warn "get-core-info failed for ${label} (exit code: $status)."
        if [ -n "$output" ]; then
            printf '%s\n' "$output" | while IFS= read -r line; do
                warn "  $line"
            done
        fi
    fi
}

# Where the APT and the APK package put the program, and the Apple team that
# signs the one of the PKG.
PACKAGED_BIN="/usr/bin/edamame_posture"
MACOS_TEAM_ID="WSL782B48J"

# only_root_can_change <path>: true when <path>, an absolute path without
# symbolic links, and every folder above it belong to root and neither their
# group nor other accounts may write to them. `ls -n` prints the number of
# the owner, in every ls there is.
only_root_can_change() {
    _orc_path="$1"
    case "$_orc_path" in
        /*) ;;
        *) return 1 ;;
    esac
    while :; do
        _orc_line=$(LC_ALL=C ls -ldn "$_orc_path" 2>/dev/null) || return 1
        # "-rwxr-xr-x 1 0 0 ...": the sixth and the ninth characters are the
        # write permission of the group and of the others.
        case "$_orc_line" in
            l*) return 1 ;;
            ?????w* | ????????w*) return 1 ;;
        esac
        [ "$(printf '%s\n' "$_orc_line" | awk '{ print $3; exit }')" = "0" ] || return 1
        [ "$_orc_path" != "/" ] || return 0
        _orc_path=$(dirname "$_orc_path")
    done
}

# binary_fit_for_root <path> [sha256]: whether an edamame_posture program that
# was on the host before this run may be started with root's rights. Yes when
# it is the file the release publishes (its SHA-256 is the one given), when it
# is the PKG's program with its signature intact (macOS), or when only root
# can have put it there. On Windows this installer raises no rights: always.
binary_fit_for_root() {
    [ "$PLATFORM" != "windows" ] || return 0
    if [ -n "${2:-}" ] && check_file_checksum "$1" "$2"; then
        return 0
    fi
    if [ "$PLATFORM" = "macos" ]; then
        /usr/bin/codesign --verify --strict \
            -R="anchor apple generic and certificate leaf[subject.OU] = \"$MACOS_TEAM_ID\"" \
            "$1" >/dev/null 2>&1
        return
    fi
    _bfr_path=$(readlink -f "$1" 2>/dev/null) || return 1
    [ -n "$_bfr_path" ] && only_root_can_change "$_bfr_path"
}

REPO_BASE_URL="https://github.com/edamametechnologies/edamame_posture_cli"
# --version: the release to install (X.Y.Z), empty for the latest published
# one. Set by the argument parsing below; a test sets it after loading the
# functions.
CONFIG_VERSION=""
# There is no fallback version. When the latest release cannot be determined,
# or neither its binary nor the previous release's can be downloaded, a binary
# install stops and says why; it used to install a hardcoded 1.3.18 behind a
# warning, a release months behind the daemon and CLI surface the action and
# the docs expect. Package manager installs (APT, APK, Homebrew, Chocolatey)
# do not need the version and are unaffected.
LATEST_RELEASE_TAG_PRIMARY=""
LATEST_RELEASE_TAG_SECONDARY=""
LATEST_REDIRECT_STATUS=""
LATEST_REDIRECT_LOCATION=""
LATEST_REDIRECT_TAG=""
LATEST_LOOKUP_ERROR=""
MACOS_PKG_ERROR=""
ARTIFACT_VERSION=""
ARTIFACT_SECONDARY_URL=""
GITHUB_RELEASES_RESPONSE=""
ARTIFACT_SECONDARY_NAME=""
ARTIFACT_DIGEST=""
BINARY_INSTALL_ERROR=""

systemd_available() {
    if [ -d /run/systemd/system ]; then
        return 0
    fi
    local init_cmd
    init_cmd=$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')
    [ "$init_cmd" = "systemd" ]
}

credentials_provided() {
    [ -n "$CONFIG_USER" ] && [ -n "$CONFIG_DOMAIN" ] && [ -n "$CONFIG_PIN" ]
}

# Extract a YAML scalar from a posture conf file (quoted or unquoted).
# Usage: conf_yaml_value <file> <key>
#
# /etc/edamame_posture.conf is chmod 600 root-owned. The installer runs as
# a non-root CI user with $SUDO, so plain grep fails closed (empty value)
# and the shared-host reuse fallback never matches -- forcing a restart
# thrash. Prefer a direct read when permitted; otherwise $SUDO cat.
conf_yaml_value() {
    _conf_file="$1"
    _conf_key="$2"
    _conf_text=""
    if [ -r "$_conf_file" ]; then
        _conf_text=$(cat "$_conf_file" 2>/dev/null || true)
    elif [ -n "${SUDO:-}" ]; then
        _conf_text=$($SUDO cat "$_conf_file" 2>/dev/null || true)
    else
        _conf_text=$(cat "$_conf_file" 2>/dev/null || true)
    fi
    # The packaged conf carries inline comments after quoted values
    # (`edamame_device_id: ""       # Optional device identifier`), so a
    # plain "strip the surrounding quotes" returned the comment as the value.
    # Double-quoted values are read up to the closing quote and unescaped
    # (the inverse of yaml_escape), so a value carried over by a re-run is
    # written back byte-identical instead of growing a backslash per run.
    printf '%s\n' "$_conf_text" | awk -v key="$_conf_key" '
        index($0, key ":") == 1 {
            v = substr($0, length(key) + 2)
            sub(/^[ \t]+/, "", v)
            q = substr(v, 1, 1)
            if (q == "\"") {
                out = ""
                i = 2
                n = length(v)
                while (i <= n) {
                    c = substr(v, i, 1)
                    if (c == "\\" && i < n) { out = out substr(v, i + 1, 1); i += 2; continue }
                    if (c == "\"") break
                    out = out c
                    i++
                }
                v = out
            } else if (q == "\047") {
                v = substr(v, 2)
                p = index(v, "\047")
                if (p > 0) v = substr(v, 1, p - 1)
            } else {
                sub(/[ \t]+#.*$/, "", v)
                sub(/[ \t]+$/, "", v)
            }
            print v
            exit
        }'
}

# read_pin_file <path>: print the PIN held on the first line of <path>
# (whitespace stripped). Fails when the file is unreadable or holds no digits
# only PIN; warns (stderr) when other accounts can read or write it.
read_pin_file() {
    _rpf_path="$1"
    if [ ! -r "$_rpf_path" ]; then
        return 1
    fi
    case "$(uname -s 2>/dev/null)" in
        MINGW*|MSYS*|CYGWIN*) ;;
        *)
            _rpf_mode=$(stat -c '%a' "$_rpf_path" 2>/dev/null || stat -f '%Lp' "$_rpf_path" 2>/dev/null || echo "")
            case "$_rpf_mode" in
                ""|600|400|700|500) ;;
                *) printf '%s\n' "WARNING: PIN file $_rpf_path is accessible to other accounts (mode $_rpf_mode); chmod 600 it" >&2 ;;
            esac
            ;;
    esac
    _rpf_pin=$(head -n 1 "$_rpf_path" | tr -d ' \t\r\n')
    case "$_rpf_pin" in
        ""|*[!0-9]*) return 1 ;;
    esac
    printf '%s' "$_rpf_pin"
}

# Escape backslashes and double quotes for a YAML double-quoted value.
yaml_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# True when a managed service (systemd unit or OpenRC script) is installed.
# Such a service reads its whole configuration, the LLM credential included,
# from /etc/edamame_posture.conf, so that file must exist whenever it does.
linux_service_installed() {
    for _lsi_path in \
        /lib/systemd/system/edamame_posture.service \
        /usr/lib/systemd/system/edamame_posture.service \
        /etc/systemd/system/edamame_posture.service \
        /etc/init.d/edamame_posture; do
        [ -f "$_lsi_path" ] && return 0
    done
    return 1
}

# ---------------------------------------------------------------------------
# Service conf merge (pure: reads the current conf, never writes anything).
#
# resolve_service_conf <conf_file>
#   Computes the SVC_* values configure_service writes. Every option group a
#   run does not supply is carried over from <conf_file> (which may be absent),
#   so re-running the installer never wipes what an earlier run or the operator
#   set -- in particular never the agentic mode or the LLM credential, whose
#   loss leaves a daemon that silently adjudicates nothing.
#     - connection (user/domain/pin): supplied when any of them is given
#     - network flags: supplied when any network option is given
#     - agentic mode / provider / interval: each on its own flag
#     - credentials: the supplied key lands in the slot the effective provider
#       implies; the other slots keep their value
#     - notification keys: supplied value, else the current one
#     - agent kill switch modes: supplied value, else the current one
#     - usage statistics and crash reports: supplied value, else the current one
#   Sets SVC_AGENTIC_CHANGED=true when mode, provider, interval, any
#   credential slot or an agent kill switch mode differs from the current conf.
# ---------------------------------------------------------------------------
resolve_service_conf() {
    _rsc_conf="$1"
    _rsc_prev() {
        _rsc_v=$(conf_yaml_value "$_rsc_conf" "$1")
        if [ -z "$_rsc_v" ]; then
            _rsc_v="$2"
        fi
        printf '%s' "$_rsc_v"
    }
    # A provider name as the wrapper reads it: lowercase, "none" for none.
    _rsc_provider_id() {
        _rsc_p=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
        [ "$_rsc_p" = "none" ] && _rsc_p=""
        printf '%s' "$_rsc_p"
    }

    if [ -n "${CONFIG_USER:-}" ] || [ -n "${CONFIG_DOMAIN:-}" ] || [ -n "${CONFIG_PIN:-}" ]; then
        SVC_USER="$CONFIG_USER"
        SVC_DOMAIN="$CONFIG_DOMAIN"
        SVC_PIN="$CONFIG_PIN"
        SVC_DEVICE_ID="${CONFIG_DEVICE_ID:-}"
    else
        SVC_USER=$(_rsc_prev edamame_user "")
        SVC_DOMAIN=$(_rsc_prev edamame_domain "")
        SVC_PIN=$(_rsc_prev edamame_pin "")
        if [ -n "${CONFIG_DEVICE_ID:-}" ]; then
            SVC_DEVICE_ID="$CONFIG_DEVICE_ID"
        else
            SVC_DEVICE_ID=$(_rsc_prev edamame_device_id "")
        fi
    fi

    if [ "${CONFIG_NETWORK_SET:-false}" = "true" ]; then
        SVC_START_LANSCAN="$CONFIG_START_LANSCAN"
        SVC_START_CAPTURE="$CONFIG_START_CAPTURE"
        SVC_WHITELIST="$CONFIG_WHITELIST"
        SVC_FAIL_ON_WHITELIST="$CONFIG_FAIL_ON_WHITELIST"
        SVC_FAIL_ON_BLACKLIST="$CONFIG_FAIL_ON_BLACKLIST"
        SVC_FAIL_ON_FINDINGS="$CONFIG_FAIL_ON_FINDINGS"
        SVC_CANCEL_ON_VIOLATION="$CONFIG_CANCEL_ON_VIOLATION"
        SVC_INCLUDE_LOCAL_TRAFFIC="$CONFIG_INCLUDE_LOCAL_TRAFFIC"
    else
        SVC_START_LANSCAN=$(_rsc_prev start_lanscan false)
        SVC_START_CAPTURE=$(_rsc_prev start_capture false)
        SVC_WHITELIST=$(_rsc_prev whitelist_name "")
        SVC_FAIL_ON_WHITELIST=$(_rsc_prev fail_on_whitelist false)
        SVC_FAIL_ON_BLACKLIST=$(_rsc_prev fail_on_blacklist false)
        SVC_FAIL_ON_FINDINGS=$(_rsc_prev fail_on_findings false)
        SVC_CANCEL_ON_VIOLATION=$(_rsc_prev cancel_on_violation false)
        SVC_INCLUDE_LOCAL_TRAFFIC=$(_rsc_prev include_local_traffic false)
    fi

    _rsc_prev_mode=$(_rsc_prev agentic_mode disabled)
    _rsc_prev_provider=$(_rsc_prev agentic_provider "")
    _rsc_prev_interval=$(_rsc_prev agentic_interval 3600)
    _rsc_prev_llm=$(_rsc_prev llm_api_key "")
    _rsc_prev_claude=$(_rsc_prev claude_api_key "")
    _rsc_prev_openai=$(_rsc_prev openai_api_key "")
    _rsc_prev_ollama=$(_rsc_prev ollama_base_url "")
    # Keys added in 2.0.2: absent from older confs, so they read as empty.
    _rsc_prev_llm_model=$(_rsc_prev llm_model "")
    _rsc_prev_llm_base_url=$(_rsc_prev llm_base_url "")
    # Keys added in 2.2.4 (Amazon Bedrock), empty in older confs too.
    _rsc_prev_bedrock=$(_rsc_prev bedrock_api_key "")
    _rsc_prev_llm_region=$(_rsc_prev llm_region "")
    # Key added in 2.3.4 (Mistral AI), empty in older confs too.
    _rsc_prev_mistral=$(_rsc_prev mistral_api_key "")

    SVC_AGENTIC_MODE="$_rsc_prev_mode"
    SVC_AGENTIC_PROVIDER="$_rsc_prev_provider"
    SVC_AGENTIC_INTERVAL="$_rsc_prev_interval"
    [ "${CONFIG_AGENTIC_MODE_SET:-false}" = "true" ] && SVC_AGENTIC_MODE="$CONFIG_AGENTIC_MODE"
    [ "${CONFIG_AGENTIC_PROVIDER_SET:-false}" = "true" ] && SVC_AGENTIC_PROVIDER="$CONFIG_AGENTIC_PROVIDER"
    [ "${CONFIG_AGENTIC_INTERVAL_SET:-false}" = "true" ] && SVC_AGENTIC_INTERVAL="$CONFIG_AGENTIC_INTERVAL"
    # "none" is how the action and the CLI spell "no provider".
    [ "$SVC_AGENTIC_PROVIDER" = "none" ] && SVC_AGENTIC_PROVIDER=""

    SVC_LLM_API_KEY="$_rsc_prev_llm"
    SVC_CLAUDE_API_KEY="$_rsc_prev_claude"
    SVC_OPENAI_API_KEY="$_rsc_prev_openai"
    SVC_OLLAMA_BASE_URL="$_rsc_prev_ollama"
    SVC_BEDROCK_API_KEY="$_rsc_prev_bedrock"
    SVC_MISTRAL_API_KEY="$_rsc_prev_mistral"
    SVC_LLM_MODEL="$_rsc_prev_llm_model"
    SVC_LLM_BASE_URL="$_rsc_prev_llm_base_url"
    # llm_model and llm_base_url belong to the provider they were set for. A
    # run that names another provider clears the ones it does not give again,
    # so a Bedrock model id or an OpenAI gateway is not handed to another
    # vendor. llm_region is read for Bedrock only and stays for a switch back.
    SVC_PREVIOUS_PROVIDER=$(_rsc_provider_id "$_rsc_prev_provider")
    SVC_LLM_OVERRIDES_CLEARED=""
    if [ -n "$SVC_AGENTIC_PROVIDER" ] && \
       [ "$(_rsc_provider_id "$SVC_AGENTIC_PROVIDER")" != "$SVC_PREVIOUS_PROVIDER" ]; then
        if [ -n "$SVC_LLM_MODEL" ] && [ -z "${CONFIG_LLM_MODEL:-}" ]; then
            SVC_LLM_OVERRIDES_CLEARED="llm_model"
        fi
        if [ -n "$SVC_LLM_BASE_URL" ]; then
            SVC_LLM_OVERRIDES_CLEARED="${SVC_LLM_OVERRIDES_CLEARED:+$SVC_LLM_OVERRIDES_CLEARED, }llm_base_url"
        fi
        SVC_LLM_MODEL=""
        SVC_LLM_BASE_URL=""
    fi
    [ -n "${CONFIG_LLM_MODEL:-}" ] && SVC_LLM_MODEL="$CONFIG_LLM_MODEL"
    SVC_LLM_REGION="$_rsc_prev_llm_region"
    [ -n "${CONFIG_LLM_REGION:-}" ] && SVC_LLM_REGION="$CONFIG_LLM_REGION"
    case "$SVC_AGENTIC_PROVIDER" in
        claude)
            [ -n "${CONFIG_LLM_API_KEY:-}" ] && SVC_CLAUDE_API_KEY="$CONFIG_LLM_API_KEY"
            # A base URL for claude/openai is an alternative endpoint.
            [ -n "${CONFIG_LLM_BASE_URL:-}" ] && SVC_LLM_BASE_URL="$CONFIG_LLM_BASE_URL"
            ;;
        openai)
            [ -n "${CONFIG_LLM_API_KEY:-}" ] && SVC_OPENAI_API_KEY="$CONFIG_LLM_API_KEY"
            [ -n "${CONFIG_LLM_BASE_URL:-}" ] && SVC_LLM_BASE_URL="$CONFIG_LLM_BASE_URL"
            ;;
        ollama)
            [ -n "${CONFIG_LLM_BASE_URL:-}" ] && SVC_OLLAMA_BASE_URL="$CONFIG_LLM_BASE_URL"
            ;;
        bedrock)
            # The endpoint is the key's region (llm_region), not a base URL.
            [ -n "${CONFIG_LLM_API_KEY:-}" ] && SVC_BEDROCK_API_KEY="$CONFIG_LLM_API_KEY"
            ;;
        mistral)
            # The key goes to Mistral's API only, never to a base URL.
            [ -n "${CONFIG_LLM_API_KEY:-}" ] && SVC_MISTRAL_API_KEY="$CONFIG_LLM_API_KEY"
            ;;
        *)
            # "edamame" and an unset provider both mean the EDAMAME Portal LLM.
            [ -n "${CONFIG_LLM_API_KEY:-}" ] && SVC_LLM_API_KEY="$CONFIG_LLM_API_KEY"
            ;;
    esac

    SVC_SLACK_BOT_TOKEN="${CONFIG_SLACK_BOT_TOKEN:-}"
    [ -n "$SVC_SLACK_BOT_TOKEN" ] || SVC_SLACK_BOT_TOKEN=$(_rsc_prev slack_bot_token "")
    SVC_SLACK_ACTIONS_CHANNEL="${CONFIG_SLACK_ACTIONS_CHANNEL:-}"
    [ -n "$SVC_SLACK_ACTIONS_CHANNEL" ] || SVC_SLACK_ACTIONS_CHANNEL=$(_rsc_prev slack_actions_channel "")
    SVC_SLACK_ESCALATIONS_CHANNEL="${CONFIG_SLACK_ESCALATIONS_CHANNEL:-}"
    [ -n "$SVC_SLACK_ESCALATIONS_CHANNEL" ] || SVC_SLACK_ESCALATIONS_CHANNEL=$(_rsc_prev slack_escalations_channel "")
    SVC_NOTIFICATION_PROVIDER=$(_rsc_prev notification_provider auto)
    SVC_NOTIFICATION_SLACK_BOT_TOKEN=$(_rsc_prev notification_slack_bot_token "")
    SVC_NOTIFICATION_SLACK_CHANNEL=$(_rsc_prev notification_slack_channel "")
    SVC_NOTIFICATION_TELEGRAM_BOT_TOKEN=$(_rsc_prev notification_telegram_bot_token "")
    SVC_NOTIFICATION_TELEGRAM_CHAT_ID=$(_rsc_prev notification_telegram_chat_id "")
    SVC_TELEGRAM_BOT_TOKEN=$(_rsc_prev telegram_bot_token "")
    SVC_TELEGRAM_CHAT_ID=$(_rsc_prev telegram_chat_id "")

    # Keys added in 2.4.1 (the agent kill switch), empty in older confs: a
    # mode this run does not give keeps its current value.
    _rsc_prev_kill_switch_policy=$(_rsc_prev agent_kill_switch_policy "")
    _rsc_prev_kill_switch_attacks=$(_rsc_prev agent_kill_switch_attacks "")
    SVC_AGENT_KILL_SWITCH_POLICY="${CONFIG_AGENT_KILL_SWITCH_POLICY:-}"
    [ -n "$SVC_AGENT_KILL_SWITCH_POLICY" ] || SVC_AGENT_KILL_SWITCH_POLICY="$_rsc_prev_kill_switch_policy"
    SVC_AGENT_KILL_SWITCH_ATTACKS="${CONFIG_AGENT_KILL_SWITCH_ATTACKS:-}"
    [ -n "$SVC_AGENT_KILL_SWITCH_ATTACKS" ] || SVC_AGENT_KILL_SWITCH_ATTACKS="$_rsc_prev_kill_switch_attacks"

    # Key added in 2.4.3 (the AI details shared with the Hub): not given, the
    # current value stays; none clears it.
    _rsc_prev_ai_details=$(_rsc_prev export_ai_details "")
    SVC_EXPORT_AI_DETAILS="${CONFIG_EXPORT_AI_DETAILS:-$_rsc_prev_ai_details}"
    [ "$SVC_EXPORT_AI_DETAILS" != "none" ] || SVC_EXPORT_AI_DETAILS=""

    # Another key added in 2.4.3 (who names the network addresses): not
    # given, the current value stays.
    _rsc_prev_name_lookup=$(_rsc_prev name_lookup "")
    SVC_NAME_LOOKUP="${CONFIG_NAME_LOOKUP:-$_rsc_prev_name_lookup}"

    # And two more (the usage statistics and the crash reports): not given,
    # the current value stays, so an upgrade never turns one back on.
    _rsc_prev_usage_statistics=$(_rsc_prev usage_statistics "")
    SVC_USAGE_STATISTICS="${CONFIG_USAGE_STATISTICS:-$_rsc_prev_usage_statistics}"
    _rsc_prev_crash_reports=$(_rsc_prev crash_reports "")
    SVC_CRASH_REPORTS="${CONFIG_CRASH_REPORTS:-$_rsc_prev_crash_reports}"

    SVC_AGENTIC_CHANGED="false"
    if [ "$SVC_USAGE_STATISTICS" != "$_rsc_prev_usage_statistics" ] || \
       [ "$SVC_CRASH_REPORTS" != "$_rsc_prev_crash_reports" ] || \
       [ "$SVC_NAME_LOOKUP" != "$_rsc_prev_name_lookup" ] || \
       [ "$SVC_EXPORT_AI_DETAILS" != "$_rsc_prev_ai_details" ] || \
       [ "$SVC_AGENT_KILL_SWITCH_POLICY" != "$_rsc_prev_kill_switch_policy" ] || \
       [ "$SVC_AGENT_KILL_SWITCH_ATTACKS" != "$_rsc_prev_kill_switch_attacks" ] || \
       [ "$SVC_AGENTIC_MODE" != "$_rsc_prev_mode" ] || \
       [ "$SVC_AGENTIC_PROVIDER" != "$_rsc_prev_provider" ] || \
       [ "$SVC_AGENTIC_INTERVAL" != "$_rsc_prev_interval" ] || \
       [ "$SVC_LLM_API_KEY" != "$_rsc_prev_llm" ] || \
       [ "$SVC_CLAUDE_API_KEY" != "$_rsc_prev_claude" ] || \
       [ "$SVC_OPENAI_API_KEY" != "$_rsc_prev_openai" ] || \
       [ "$SVC_OLLAMA_BASE_URL" != "$_rsc_prev_ollama" ] || \
       [ "$SVC_LLM_MODEL" != "$_rsc_prev_llm_model" ] || \
       [ "$SVC_LLM_BASE_URL" != "$_rsc_prev_llm_base_url" ] || \
       [ "$SVC_BEDROCK_API_KEY" != "$_rsc_prev_bedrock" ] || \
       [ "$SVC_LLM_REGION" != "$_rsc_prev_llm_region" ] || \
       [ "$SVC_MISTRAL_API_KEY" != "$_rsc_prev_mistral" ]; then
        SVC_AGENTIC_CHANGED="true"
    fi
    return 0
}

# True when the resolved settings carry any LLM credential slot.
service_conf_has_credential() {
    [ -n "$SVC_LLM_API_KEY" ] || [ -n "$SVC_CLAUDE_API_KEY" ] || \
        [ -n "$SVC_OPENAI_API_KEY" ] || [ -n "$SVC_OLLAMA_BASE_URL" ] || \
        { [ -n "$SVC_BEDROCK_API_KEY" ] && [ -n "$SVC_LLM_REGION" ] && [ -n "$SVC_LLM_MODEL" ]; } || \
        [ -n "$SVC_MISTRAL_API_KEY" ]
}

# True when the resolved settings enable the AI assistant but carry no
# credential for it: the daemon would start with nothing adjudicated.
service_conf_agentic_without_credential() {
    [ "$SVC_AGENTIC_MODE" != "disabled" ] && [ "$SVC_AGENTIC_MODE" != "off" ] && \
        [ -n "$SVC_AGENTIC_MODE" ] && ! service_conf_has_credential
}

# True when this run asked for anything the service conf holds.
service_conf_requested() {
    [ -n "${CONFIG_USER:-}" ] || [ -n "${CONFIG_DOMAIN:-}" ] || [ -n "${CONFIG_PIN:-}" ] || \
        [ -n "${CONFIG_DEVICE_ID:-}" ] || \
        [ "${CONFIG_NETWORK_SET:-false}" = "true" ] || \
        [ "${CONFIG_AGENTIC_MODE_SET:-false}" = "true" ] || \
        [ "${CONFIG_AGENTIC_PROVIDER_SET:-false}" = "true" ] || \
        [ "${CONFIG_AGENTIC_INTERVAL_SET:-false}" = "true" ] || \
        [ -n "${CONFIG_LLM_API_KEY:-}" ] || [ -n "${CONFIG_LLM_BASE_URL:-}" ] || \
        [ -n "${CONFIG_LLM_MODEL:-}" ] || [ -n "${CONFIG_LLM_REGION:-}" ] || \
        [ -n "${CONFIG_SLACK_BOT_TOKEN:-}" ] || [ -n "${CONFIG_SLACK_ACTIONS_CHANNEL:-}" ] || \
        [ -n "${CONFIG_SLACK_ESCALATIONS_CHANNEL:-}" ] || \
        [ -n "${CONFIG_AGENT_KILL_SWITCH_POLICY:-}" ] || [ -n "${CONFIG_AGENT_KILL_SWITCH_ATTACKS:-}" ] || \
        [ -n "${CONFIG_EXPORT_AI_DETAILS:-}" ] || [ -n "${CONFIG_NAME_LOOKUP:-}" ] || \
        [ -n "${CONFIG_USAGE_STATISTICS:-}" ] || [ -n "${CONFIG_CRASH_REPORTS:-}" ]
}

# True when this run asks for the AI assistant.
agentic_requested() {
    # `off` only turns loops off: no reason to start a daemon for it.
    [ "$CONFIG_AGENTIC_MODE_SET" = "true" ] && [ "$CONFIG_AGENTIC_MODE" != "disabled" ] && \
        [ "$CONFIG_AGENTIC_MODE" != "off" ] && [ -n "$CONFIG_AGENTIC_MODE" ]
}

# render_service_conf: print the conf for the SVC_* values on stdout.
# SVC_DEVICE_ID may be overridden by the caller between resolve and render.
render_service_conf() {
    cat <<EOF
# EDAMAME Posture Service Configuration
# This file is read by the service wrapper (edamame_posture_daemon.sh).
# It holds the LLM credential, so it is root-owned and mode 0600.

# ============================================================================
# Connection Settings (leave empty for disconnected mode)
# ============================================================================
edamame_user: "$(yaml_escape "$SVC_USER")"
edamame_domain: "$(yaml_escape "$SVC_DOMAIN")"
edamame_pin: "$(yaml_escape "$SVC_PIN")"
edamame_device_id: "$(yaml_escape "$SVC_DEVICE_ID")"

# ============================================================================
# Network Monitoring (optional)
# ============================================================================
start_lanscan: "$(yaml_escape "$SVC_START_LANSCAN")"
start_capture: "$(yaml_escape "$SVC_START_CAPTURE")"
whitelist_name: "$(yaml_escape "$SVC_WHITELIST")"
fail_on_whitelist: "$(yaml_escape "$SVC_FAIL_ON_WHITELIST")"
fail_on_blacklist: "$(yaml_escape "$SVC_FAIL_ON_BLACKLIST")"
fail_on_findings: "$(yaml_escape "$SVC_FAIL_ON_FINDINGS")"
cancel_on_violation: "$(yaml_escape "$SVC_CANCEL_ON_VIOLATION")"
include_local_traffic: "$(yaml_escape "$SVC_INCLUDE_LOCAL_TRAFFIC")"

# ============================================================================
# AI Assistant (Agentic) Configuration
# ============================================================================

# Agentic Mode
# - auto: Automatically process and resolve safe/low-risk todos; escalate high-risk items
# - analyze: Gather recommendations without executing changes
# - off: Turn the Assistant and both detection engines off at every start
# - disabled: Leave them as last set (default; a fresh install has them off)
agentic_mode: "$(yaml_escape "$SVC_AGENTIC_MODE")"

EOF
    # The agent kill switch keys are written only once a mode is set, by an
    # option of this run or already in the conf. Without one the conf is,
    # byte for byte, what the installer wrote before the keys existed: a
    # re-run on a host that never asked for the kill switch rewrites nothing,
    # and the conf's modification time, which the restart decision reads,
    # does not move. An absent key and an empty one mean the same to the
    # service: the stored setting is left as it is.
    if [ -n "$SVC_AGENT_KILL_SWITCH_POLICY" ] || [ -n "$SVC_AGENT_KILL_SWITCH_ATTACKS" ]; then
        cat <<EOF
# ============================================================================
# Agent Kill Switch (optional, edamame_posture 2.4.1 and later)
# ============================================================================
# Each key is off, warn (report what would be stopped) or enforce (stop the
# agent's own processes; the daemon and a CI job go on). Empty: the stored
# setting is left as it is (off on a new install). agent_kill_switch_policy
# also takes quarantine (edamame_posture 2.4.2 and later): enforce, and the
# agent's own programs are non-runnable until the policy passes again.
# - agent_kill_switch_policy: the organization's AI policy fails on this
#   device because of an agent
# - agent_kill_switch_attacks: a confirmed Critical attack pattern finding is
#   attributed to an agent
agent_kill_switch_policy: "$(yaml_escape "$SVC_AGENT_KILL_SWITCH_POLICY")"
agent_kill_switch_attacks: "$(yaml_escape "$SVC_AGENT_KILL_SWITCH_ATTACKS")"

EOF
    fi
    # Written only once it is set, for the same reason.
    if [ -n "$SVC_EXPORT_AI_DETAILS" ]; then
        cat <<EOF
# ============================================================================
# AI details shared with the EDAMAME Hub (optional, 2.4.3 and later)
# ============================================================================
# A comma-separated list of agents, mcp, programs, folders (the names of the
# folders each agent used), secrets, findings. Never the content of a file.
# Empty: what is shared is left as it is (nothing on a new install).
export_ai_details: "$(yaml_escape "$SVC_EXPORT_AI_DETAILS")"

EOF
    fi
    # And this one.
    if [ -n "$SVC_NAME_LOOKUP" ]; then
        cat <<EOF
# ============================================================================
# Names of the network addresses (optional, 2.4.3 and later)
# ============================================================================
# Who the capture asks for the names of the addresses that no TLS handshake or
# DNS answer named: public (Google, Cloudflare and Quad9), system (this
# computer's own DNS servers, and no other) or none (nobody).
# Empty: the stored setting is left as it is (public on a new install).
name_lookup: "$(yaml_escape "$SVC_NAME_LOOKUP")"

EOF
    fi
    # And these two.
    if [ -n "$SVC_USAGE_STATISTICS" ] || [ -n "$SVC_CRASH_REPORTS" ]; then
        cat <<EOF
# ============================================================================
# Usage statistics and crash reports (optional, 2.4.3 and later)
# ============================================================================
# What this service sends EDAMAME about itself: usage statistics, and crash and
# error reports. off: none is sent, from the start of the service on.
# Empty or on: sent, unless it was turned off elsewhere (an off always wins).
usage_statistics: "$(yaml_escape "$SVC_USAGE_STATISTICS")"
crash_reports: "$(yaml_escape "$SVC_CRASH_REPORTS")"

EOF
    fi
    cat <<EOF
# ============================================================================
# LLM Provider Configuration
# ============================================================================
#
# The installer copies EDAMAME_LLM_API_KEY / EDAMAME_LLM_BASE_URL (or the
# --llm-api-key / --llm-base-url flags) into the slot the provider implies:
#   - edamame: EDAMAME Portal LLM (recommended) -> llm_api_key
#   - claude:  Anthropic Claude                 -> claude_api_key
#   - openai:  OpenAI                           -> openai_api_key
#   - ollama:  Local Ollama                     -> ollama_base_url
#   - bedrock: Amazon Bedrock API key           -> bedrock_api_key
#              (with llm_region, the key's AWS region, and llm_model)
#   - mistral: Mistral AI API key               -> mistral_api_key
#
agentic_provider: "$(yaml_escape "$SVC_AGENTIC_PROVIDER")"

# Credentials. The service manager does not inherit the environment of the
# shell that ran the installer, so the key lives here; this file is 0600.
llm_api_key: "$(yaml_escape "$SVC_LLM_API_KEY")"
claude_api_key: "$(yaml_escape "$SVC_CLAUDE_API_KEY")"
openai_api_key: "$(yaml_escape "$SVC_OPENAI_API_KEY")"
ollama_base_url: "$(yaml_escape "$SVC_OLLAMA_BASE_URL")"
bedrock_api_key: "$(yaml_escape "$SVC_BEDROCK_API_KEY")"
mistral_api_key: "$(yaml_escape "$SVC_MISTRAL_API_KEY")"

# Optional overrides for claude / openai / ollama / mistral (empty = provider
# default; Mistral's is mistral-medium-latest, when the key's model list has
# it): the model, and an alternative endpoint for claude / openai. Bedrock needs
# llm_model (an inference profile or model id the key can call) and
# llm_region (the AWS region the key was created in).
llm_model: "$(yaml_escape "$SVC_LLM_MODEL")"
llm_base_url: "$(yaml_escape "$SVC_LLM_BASE_URL")"
llm_region: "$(yaml_escape "$SVC_LLM_REGION")"

# ============================================================================
# Unified Notifications (optional, preferred)
# ============================================================================
# notification_provider: auto (default), slack, telegram or both
notification_provider: "$(yaml_escape "$SVC_NOTIFICATION_PROVIDER")"
notification_slack_bot_token: "$(yaml_escape "$SVC_NOTIFICATION_SLACK_BOT_TOKEN")"
notification_slack_channel: "$(yaml_escape "$SVC_NOTIFICATION_SLACK_CHANNEL")"
notification_telegram_bot_token: "$(yaml_escape "$SVC_NOTIFICATION_TELEGRAM_BOT_TOKEN")"
notification_telegram_chat_id: "$(yaml_escape "$SVC_NOTIFICATION_TELEGRAM_CHAT_ID")"

# ============================================================================
# Legacy Notification Keys (backward compatibility)
# ============================================================================

# Slack Bot Token (starts with xoxb-)
slack_bot_token: "$(yaml_escape "$SVC_SLACK_BOT_TOKEN")"

# Slack Actions Channel (channel ID, e.g., C01234567)
slack_actions_channel: "$(yaml_escape "$SVC_SLACK_ACTIONS_CHANNEL")"

# Slack Escalations Channel (channel ID, e.g., C07654321)
slack_escalations_channel: "$(yaml_escape "$SVC_SLACK_ESCALATIONS_CHANNEL")"

telegram_bot_token: "$(yaml_escape "$SVC_TELEGRAM_BOT_TOKEN")"
telegram_chat_id: "$(yaml_escape "$SVC_TELEGRAM_CHAT_ID")"

# ============================================================================
# Agentic Processing Configuration
# ============================================================================

# Processing interval in seconds
agentic_interval: "$(yaml_escape "$SVC_AGENTIC_INTERVAL")"
EOF
}

# write_service_conf <tmp_file> <conf_file>
# Installs <tmp_file> as <conf_file>, root-owned 0600, without a window in
# which a newly created conf (it carries the LLM key) is world-readable.
# Leaves an identical conf untouched so its mtime -- which the restart
# provenance test reads -- does not move. Sets CONF_CHANGED.
write_service_conf() {
    _wsc_tmp="$1"
    _wsc_conf="$2"
    CONF_CHANGED="true"
    if ${SUDO:-} cmp -s "$_wsc_tmp" "$_wsc_conf" 2>/dev/null; then
        CONF_CHANGED="false"
    fi
    if [ "$CONF_CHANGED" = "true" ]; then
        if [ ! -e "$_wsc_conf" ]; then
            (umask 077 && ${SUDO:-} touch "$_wsc_conf")
        fi
        ${SUDO:-} chmod 600 "$_wsc_conf"
        ${SUDO:-} cp "$_wsc_tmp" "$_wsc_conf"
    fi
    # The packaged conf of older releases arrived world-readable; tighten it
    # whether or not this run rewrote it. chmod moves ctime, not mtime.
    ${SUDO:-} chmod 600 "$_wsc_conf" 2>/dev/null || true
}

is_posture_process_running() {
    if [ "$PLATFORM" = "windows" ]; then
        tasklist //FI "IMAGENAME eq edamame_posture.exe" 2>/dev/null | grep -qi "edamame_posture" 2>/dev/null
    else
        pgrep -f "edamame_posture" >/dev/null 2>&1
    fi
}

wait_for_process_exit() {
    local max_wait="${1:-10}"
    local wait_interval=2
    local elapsed=0

    while [ $elapsed -lt $max_wait ]; do
        if ! is_posture_process_running; then
            return 0
        fi
        sleep $wait_interval
        elapsed=$((elapsed + wait_interval))
    done

    return 1
}

stop_existing_posture() {
    info "Stopping existing edamame_posture instances..."
    if [ "$PLATFORM" = "windows" ]; then
        # Try graceful stop first to let the daemon release its TCP port
        if command -v edamame_posture >/dev/null 2>&1; then
            edamame_posture stop >/dev/null 2>&1 || true
        elif command -v edamame_posture.exe >/dev/null 2>&1; then
            edamame_posture.exe stop >/dev/null 2>&1 || true
        fi
        # Wait for graceful shutdown
        if wait_for_process_exit 10; then
            info "Daemon stopped gracefully"
            return 0
        fi
        # Fall back to force kill if graceful stop didn't work
        warn "Graceful stop timed out, force killing..."
        taskkill //F //IM edamame_posture.exe >/dev/null 2>&1 || true
        # Wait for the force-killed process to fully exit and release resources
        wait_for_process_exit 5 || warn "Process may still be exiting"
    else
        # The program this run installed or chose; before there is one, the one
        # on PATH when it may be started as root. Without either, the daemon is
        # stopped by its process name.
        local stop_binary="${RESOLVED_BINARY_PATH:-}"
        if [ -z "$stop_binary" ]; then
            stop_binary=$(command -v edamame_posture 2>/dev/null || true)
            if [ -n "$stop_binary" ] && ! binary_fit_for_root "$stop_binary" "${ARTIFACT_DIGEST:-}"; then
                $SUDO pkill -x edamame_posture >/dev/null 2>&1 || true
                stop_binary=""
            fi
        fi
        if [ -n "$stop_binary" ]; then
            $SUDO "$stop_binary" stop >/dev/null 2>&1 || true
        fi
        # Exact process name only. `pkill -f edamame_posture` matches rustc
        # command lines with `--out-dir /tmp/edamame_posture/...` and kills
        # concurrent cargo builds on the shared Linux runner host.
        pkill -x edamame_posture >/dev/null 2>&1 || true
    fi
}

# resolve_latest_redirect: resolve the latest release tag via the github.com
# /releases/latest HTML redirect. This is NOT subject to the api.github.com IP
# allow list that edamametechnologies has enabled on the org (which blocks
# github-hosted runner pools with HTTP 403 even with $GITHUB_TOKEN). The
# redirect is served by github.com itself and works without authentication
# for any public repo.
# Sets LATEST_REDIRECT_STATUS (the HTTP status, 000 when nothing answered),
# LATEST_REDIRECT_LOCATION and LATEST_REDIRECT_TAG (X.Y.Z, empty unless the
# answer redirects to a release tag). Run it in the current shell to keep
# them (the failure message names what the lookup got); returns 1 unless it
# found a tag.
resolve_latest_redirect() {
    local redirect_url="${REPO_BASE_URL}/releases/latest"
    local location=""
    local http_code=""
    LATEST_REDIRECT_STATUS="000"
    LATEST_REDIRECT_LOCATION=""
    LATEST_REDIRECT_TAG=""
    if command -v curl >/dev/null 2>&1; then
        local tmp
        tmp=$(mktemp)
        http_code=$(curl --connect-timeout 10 --max-time 30 -sI -o "$tmp" -w "%{http_code}" "$redirect_url" 2>/dev/null || echo "000")
        location=$(grep -i '^location:' "$tmp" 2>/dev/null | tail -1 | sed -E 's/^[Ll]ocation:[[:space:]]*//' | tr -d '\r' || true)
        rm -f "$tmp"
    elif command -v wget >/dev/null 2>&1; then
        local headers
        headers=$(wget --max-redirect=0 --server-response --timeout=30 -q -O /dev/null "$redirect_url" 2>&1 || true)
        http_code=$(echo "$headers" | awk '/HTTP\//{print $2}' | tail -1)
        location=$(echo "$headers" | awk '/[Ll]ocation:/{print $2}' | tail -1 | tr -d '\r')
    fi
    # A failed curl prints its own 000 before the `|| echo` one: the status is
    # the first three digits, as the old `30*` match read it.
    case "$http_code" in
        [0-9][0-9][0-9]*) LATEST_REDIRECT_STATUS=$(printf '%s' "$http_code" | cut -c1-3) ;;
    esac
    LATEST_REDIRECT_LOCATION="$location"
    case "$LATEST_REDIRECT_STATUS" in
        30*) ;;
        *) return 1 ;;
    esac
    if [ -z "$location" ]; then
        return 1
    fi
    LATEST_REDIRECT_TAG=$(printf '%s\n' "$location" | sed -nE 's@.*/releases/tag/v([0-9][0-9.]*)/?$@\1@p')
    [ -n "$LATEST_REDIRECT_TAG" ]
}

fetch_latest_tag_via_redirect() {
    resolve_latest_redirect || true
    [ -n "$LATEST_REDIRECT_TAG" ] || return 1
    printf '%s\n' "$LATEST_REDIRECT_TAG"
}

# What the latest-release lookup got, for the failure messages: the redirect
# as fetch_latest_release_tag last saw it (in this shell), then the API.
latest_release_lookup_failure() {
    local redirect_url="${REPO_BASE_URL}/releases/latest"
    case "${LATEST_REDIRECT_STATUS:-000}" in
        000) printf '%s did not answer (no network, or a proxy or firewall refused the connection)' "$redirect_url" ;;
        30*) printf '%s did not redirect to a release (%s)' "$redirect_url" "${LATEST_REDIRECT_LOCATION:-no Location header}" ;;
        *) printf '%s answered HTTP %s' "$redirect_url" "$LATEST_REDIRECT_STATUS" ;;
    esac
    printf ', and the GitHub API (api.github.com) returned no release'
}

# How to get a posture anyway. With --version there is no other release to
# fall back to; without it, the installer follows the latest published one.
no_version_fallback_hint() {
    if [ -n "$CONFIG_VERSION" ]; then
        printf 'Asked for %s (--version): no other release is installed in its place. Check that release v%s exists at %s/releases and carries this platform'"'"'s assets.' "$CONFIG_VERSION" "$CONFIG_VERSION" "$REPO_BASE_URL"
        return 0
    fi
    printf 'This installer does not fall back to an older release: run it again later, pin a release with --version X.Y.Z, or install one by hand from %s/releases.' "$REPO_BASE_URL"
}

# requested_version_valid VERSION: a release version as --version takes it,
# X.Y.Z, the whole value: grep would test each line of a value with a
# newline in it, so a second line could ride along with a valid first one.
requested_version_valid() {
    case "$1" in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
        *.*.*.*) return 1 ;;
        *.*.*) return 0 ;;
    esac
    return 1
}

# posture_binary_version BINARY: the X.Y.Z an edamame_posture binary reports
# (`--version`), empty when it does not run.
posture_binary_version() {
    "$1" --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1
}

# wget with the GitHub token. GNU Wget 1.x reads the header from a startup file
# (WGETRC: owner-only, removed after the request). WGETRC replaces the user's
# own startup file for that request, so the user's settings (a proxy, a CA) are
# copied into it first; the user's file is only read. The subshell's traps
# remove the file however the request ends (an interrupt too) and leave the
# script's own traps alone. Another wget (BusyBox on Alpine, wget2) takes the
# header as an option.
wget_with_github_token() {
    if wget --version 2>/dev/null | grep -q '^GNU Wget 1\.'; then
        (
            _wgetrc=""
            trap '[ -z "$_wgetrc" ] || rm -f "$_wgetrc"' EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            _wgetrc=$(mktemp "${TMPDIR:-/tmp}/edamame-wgetrc.XXXXXX") || exit 1
            _own_wgetrc="${WGETRC:-${HOME:-}/.wgetrc}"
            if [ -f "$_own_wgetrc" ] && [ -r "$_own_wgetrc" ]; then
                cat "$_own_wgetrc" > "$_wgetrc"
                echo >> "$_wgetrc"
            fi
            printf 'header = Authorization: token %s\n' "$GITHUB_TOKEN" >> "$_wgetrc"
            WGETRC="$_wgetrc" wget "$@"
        )
        return
    fi
    wget --header="Authorization: token $GITHUB_TOKEN" "$@"
}

fetch_latest_version() {
    if [ -n "$CONFIG_VERSION" ]; then
        printf '%s\n' "$CONFIG_VERSION"
        return 0
    fi
    # Try the redirect path first. It is the only reliable mechanism on github-
    # hosted runner pools (api.github.com is blocked by the org IP allow list).
    local redirect_tag
    redirect_tag=$(fetch_latest_tag_via_redirect 2>/dev/null || true)
    if [ -n "$redirect_tag" ]; then
        echo "$redirect_tag"
        return 0
    fi
    local owner_repo
    owner_repo=$(echo "$REPO_BASE_URL" | sed 's|https://github.com/||')
    local api_url="https://api.github.com/repos/${owner_repo}/releases/latest"
    local json=""
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            # The header from stdin (--config -).
            json=$(printf 'header = "Authorization: token %s"\n' "$GITHUB_TOKEN" \
                | curl --config - --connect-timeout 10 --max-time 30 -fsSL "$api_url" 2>/dev/null) || json=""
        else
            json=$(curl --connect-timeout 10 --max-time 30 -fsSL "$api_url" 2>/dev/null) || json=""
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            json=$(wget_with_github_token --timeout=30 -q -O - "$api_url" 2>/dev/null) || json=""
        else
            json=$(wget --timeout=30 -q -O - "$api_url" 2>/dev/null) || json=""
        fi
    fi
    echo "$json" | grep -m1 '"tag_name"' | sed -E 's/.*"v?([^"]+)".*/\1/' | sed 's/^v//'
}

# Status 1, with nothing printed, when no program is published for the pair.
determine_linux_suffix() {
    # $1 -> arch, $2 -> libc flavor (gnu|musl)
    local arch="$1"
    local libc="$2"
    case "$arch" in
        x86_64)
            if [ "$libc" = "musl" ]; then
                echo "x86_64-unknown-linux-musl"
            else
                echo "x86_64-unknown-linux-gnu"
            fi
            ;;
        i686)
            [ "$libc" != "musl" ] || return 1
            echo "i686-unknown-linux-gnu"
            ;;
        aarch64)
            if [ "$libc" = "musl" ]; then
                echo "aarch64-unknown-linux-musl"
            else
                echo "aarch64-unknown-linux-gnu"
            fi
            ;;
        armv7|armv7l|armhf)
            [ "$libc" != "musl" ] || return 1
            echo "armv7-unknown-linux-gnueabihf"
            ;;
        *)
            return 1
            ;;
    esac
}

fetch_release_feed() {
    if [ -n "$GITHUB_RELEASES_RESPONSE" ]; then
        return 0
    fi
    # The releases list holds drafts and prereleases too, newest first:
    # published_release_tags reads past them. --version reads that release
    # alone, by its tag (a prerelease included), for its asset digests.
    local api="https://api.github.com/repos/edamametechnologies/edamame_posture_cli/releases?per_page=5"
    if [ -n "$CONFIG_VERSION" ]; then
        api="https://api.github.com/repos/edamametechnologies/edamame_posture_cli/releases/tags/v${CONFIG_VERSION}"
    fi
    local response=""
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            # The header from stdin (--config -).
            response=$(printf 'header = "Authorization: token %s"\n' "$GITHUB_TOKEN" \
                | curl --config - --connect-timeout 10 --max-time 30 -fsSL "$api" 2>/dev/null) || response=""
        else
            response=$(curl --connect-timeout 10 --max-time 30 -fsSL "$api" 2>/dev/null) || response=""
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            response=$(wget_with_github_token --timeout=30 -q -O - "$api" 2>/dev/null) || response=""
        else
            response=$(wget --timeout=30 -q -O - "$api" 2>/dev/null) || response=""
        fi
    fi
    if [ -n "$response" ]; then
        GITHUB_RELEASES_RESPONSE="$response"
        return 0
    fi
    return 1
}

# published_release_tags JSON: the tags (without the v) of the releases of a
# GitHub releases list that are published, neither a draft nor a prerelease,
# in the list's order (newest first). The release pipeline assembles a
# version as a prerelease and tests it before it publishes it: all that time
# the list shows it first, so it is read past. A release whose draft or
# prerelease field is missing is left out.
# The JSON is read as JSON, one character at a time: strings (a release
# body that quotes these fields, braces included) are skipped, and only the
# keys of a release object itself count (an element of the top-level list,
# or the top-level object of /releases/tags), whatever their order and
# whatever nested object (author, assets) carries a key of the same name. A
# release object that does not close (a cut answer) is left out. POSIX awk
# only, as get_asset_digest_from_json: mawk, BusyBox awk, macOS awk, gawk;
# pretty and compact JSON read the same.
published_release_tags() {
    printf '%s\n' "$1" | awk '
        function take(v) {
            if (key == "tag_name") { tag = v; sub(/^v/, "", tag) }
            else if (key == "draft") draft = v
            else if (key == "prerelease") pre = v
            key = ""; want = 0
        }
        BEGIN { depth = 0; rd = 0; instr = 0; esc = 0; want = 0; key = ""; pending = ""; word = "" }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                c = substr($0, i, 1)
                if (instr) {
                    if (esc) { esc = 0; str = str c }
                    else if (c == "\\") esc = 1
                    else if (c == "\"") {
                        instr = 0
                        if (want && depth == rd) take(str)
                        else if (depth == rd) pending = str
                    } else str = str c
                    continue
                }
                if (c ~ /[A-Za-z0-9.+-]/) { word = word c; continue }
                if (word != "") { if (want && depth == rd) take(word); word = "" }
                if (c == "\"") { instr = 1; str = ""; pending = "" }
                else if (c == ":") {
                    if (pending != "" && depth == rd) { key = pending; want = 1 }
                    pending = ""
                } else if (c == "{" || c == "[") {
                    if (rd == 0) rd = (c == "[") ? 2 : 1
                    if (depth == rd - 1 && c == "{") { tag = ""; draft = ""; pre = "" }
                    depth++; want = 0; pending = ""
                } else if (c == "}" || c == "]") {
                    if (c == "}" && depth == rd && tag != "" && draft == "false" && pre == "false") print tag
                    depth--; want = 0; pending = ""
                } else if (c == ",") { want = 0; pending = "" }
            }
            if (word != "") { if (want && depth == rd) take(word); word = "" }
        }'
}

fetch_latest_release_tag() {
    if [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
        return 0
    fi
    if [ -n "$CONFIG_VERSION" ]; then
        # --version: that release, and no other one to fall back to. Its
        # feed is read for the asset digests only.
        fetch_release_feed || true
        LATEST_RELEASE_TAG_PRIMARY="$CONFIG_VERSION"
        LATEST_RELEASE_TAG_SECONDARY=""
        return 0
    fi
    if fetch_release_feed; then
        local response="$GITHUB_RELEASES_RESPONSE"
        if [ -n "$response" ]; then
            local tags
            tags=$(published_release_tags "$response")
            LATEST_RELEASE_TAG_PRIMARY=$(printf '%s\n' "$tags" | sed -n '1p')
            LATEST_RELEASE_TAG_SECONDARY=$(printf '%s\n' "$tags" | sed -n '2p')
            if [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
                return 0
            fi
        fi
    fi
    # api.github.com is blocked by the org IP allow list on github-hosted
    # runners; fall back to the github.com /releases/latest redirect, which is
    # not subject to that allow list. We only get a single tag (the latest),
    # so LATEST_RELEASE_TAG_SECONDARY stays empty -- the consumer code already
    # tolerates that. Called in this shell, so what the redirect answered is
    # kept for the failure message.
    resolve_latest_redirect 2>/dev/null || true
    if [ -n "$LATEST_REDIRECT_TAG" ]; then
        LATEST_RELEASE_TAG_PRIMARY="$LATEST_REDIRECT_TAG"
        return 0
    fi
    return 1
}

# get_asset_digest_from_json <json> <asset>: the sha256 GitHub reports for a
# release asset in the releases API JSON, lowercase hex; returns 1 when the
# JSON does not list the asset with a digest. POSIX awk only (no gawk
# extensions such as match(s, re, array)): it runs with mawk (the
# Debian/Ubuntu awk), BusyBox awk (Alpine) and macOS awk as well as gawk. The
# JSON is split on , { and } first: pretty-printed and compact JSON parse the
# same.
get_asset_digest_from_json() {
    local json="$1"
    local asset_name="$2"
    if [ -z "$json" ] || [ -z "$asset_name" ]; then
        return 1
    fi
    # shellcheck disable=SC2020 # three characters, each to a newline
    printf '%s\n' "$json" | tr ',{}' '\n\n\n' | awk -v asset="$asset_name" '
        function value(s) {
            sub(/^[^:]*:[ \t]*"/, "", s)
            sub(/".*$/, "", s)
            return s
        }
        /^[ \t]*"name"[ \t]*:/ { in_asset = (value($0) == asset); next }
        in_asset && /^[ \t]*"digest"[ \t]*:/ {
            d = value($0)
            sub(/^sha256:/, "", d)
            if (length(d) == 64 && d ~ /^[0-9a-fA-F]+$/) {
                print tolower(d)
                found = 1
            }
            exit
        }
        END { exit !found }'
}

# True when the releases API JSON reports a sha256 digest for any asset.
json_has_asset_digests() {
    # shellcheck disable=SC2020 # three characters, each to a newline
    printf '%s\n' "$1" | tr ',{}' '\n\n\n' | grep -Eq '^[[:space:]]*"digest"[[:space:]]*:[[:space:]]*"sha256:[0-9a-fA-F]{64}"'
}

# --- Release checksums --------------------------------------------------------
# A downloaded release asset is checked against what its release publishes:
#   1. SHA256SUMS, a release asset since 2.0.2 (release_checksums.yml), read
#      from its public download URL like the binary itself, so neither the
#      org IP allow list nor the API rate limit gets in the way;
#   2. the digest GitHub computes for every asset, from the releases API.
# The download must match every digest that could be read. When the release
# publishes a checksum that cannot be read or does not match, the install
# stops; only a release that publishes no checksum at all (no SHA256SUMS,
# no GitHub digest) installs unverified, and says so.
RELEASE_SUMS_VERSION=""
RELEASE_SUMS_STATE=""
RELEASE_SUMS=""
ASSET_DIGEST=""
ASSET_DIGEST_STATE=""
ASSET_DIGEST_DETAIL=""
VERIFY_ERROR=""

# load_release_sums <version>: the release's SHA256SUMS into RELEASE_SUMS,
# once per version. RELEASE_SUMS_STATE: found, absent (HTTP 404: the release
# publishes none) or unavailable (it could not be read, or is not a
# SHA256SUMS file).
load_release_sums() {
    [ "$RELEASE_SUMS_VERSION" = "$1" ] && return 0
    RELEASE_SUMS_VERSION="$1"
    RELEASE_SUMS=""
    RELEASE_SUMS_STATE="unavailable"
    local url="${REPO_BASE_URL}/releases/download/v$1/SHA256SUMS"
    local tmp code=""
    tmp=$(mktemp) || return 0
    if command -v curl >/dev/null 2>&1; then
        code=$(curl --connect-timeout 10 --max-time 60 -sSL -o "$tmp" -w '%{http_code}' "$url" 2>/dev/null) || code="000"
    elif command -v wget >/dev/null 2>&1; then
        if wget -q --timeout=60 -O "$tmp" "$url" 2>/dev/null; then
            code="200"
        else
            code=$(wget --server-response --spider --timeout=30 "$url" 2>&1 | awk '/HTTP\//{print $2}' | tail -1)
        fi
    fi
    case "$code" in
        200)
            # sha256sum lines only ("<64 hex>  <name>"); anything else (a
            # proxy's error page) is not read as a checksum file.
            if grep -Eq '^[0-9a-fA-F]{64}[[:space:]]+[*]?[^[:space:]]+$' "$tmp" && \
               ! grep -Evq '^[0-9a-fA-F]{64}[[:space:]]+[*]?[^[:space:]]+$|^$' "$tmp"; then
                RELEASE_SUMS=$(cat "$tmp")
                RELEASE_SUMS_STATE="found"
            fi
            ;;
        404) RELEASE_SUMS_STATE="absent" ;;
    esac
    rm -f "$tmp"
    return 0
}

# release_sums_digest <asset>: the asset's sha256 in RELEASE_SUMS, lowercase;
# nothing when it is not listed.
release_sums_digest() {
    printf '%s\n' "$RELEASE_SUMS" | awk -v n="$1" '
        { name = $2; sub(/^\*/, "", name) }
        name == n { print tolower($1); exit }'
}

# resolve_asset_digest <version> <asset>
#   What release v<version> publishes for one of its assets. Sets
#   ASSET_DIGEST (the expected sha256, lowercase; empty unless found),
#   ASSET_DIGEST_DETAIL (where each source stood, for the messages) and
#   ASSET_DIGEST_STATE:
#     found     from SHA256SUMS or GitHub (both must agree when both are read)
#     conflict  SHA256SUMS and GitHub's digest disagree
#     none      the release publishes no checksum: no SHA256SUMS (HTTP 404)
#               and GitHub reports no digest for its assets
#     unknown   a checksum may be published but could not be read
resolve_asset_digest() {
    local version="$1"
    local asset="$2"
    local sums_digest="" sums_note="" api_digest="" api_note=""
    ASSET_DIGEST=""
    ASSET_DIGEST_STATE="unknown"
    load_release_sums "$version"
    case "$RELEASE_SUMS_STATE" in
        found)
            sums_digest=$(release_sums_digest "$asset")
            if [ -n "$sums_digest" ]; then
                sums_note="SHA256SUMS of v${version} lists it"
            else
                sums_note="SHA256SUMS of v${version} does not list it"
            fi
            ;;
        absent) sums_note="v${version} publishes no SHA256SUMS" ;;
        *) sums_note="the SHA256SUMS of v${version} could not be read" ;;
    esac
    if fetch_release_feed; then
        api_digest=$(get_asset_digest_from_json "$GITHUB_RELEASES_RESPONSE" "$asset" 2>/dev/null || true)
        if [ -n "$api_digest" ]; then
            api_note="GitHub reports its digest"
        else
            api_note="the GitHub releases API reports no digest for it"
        fi
    else
        api_note="the GitHub releases API did not answer"
    fi
    ASSET_DIGEST_DETAIL="${sums_note}; ${api_note}"
    if [ -n "$sums_digest" ] && [ -n "$api_digest" ] && [ "$sums_digest" != "$api_digest" ]; then
        ASSET_DIGEST_STATE="conflict"
    elif [ -n "$sums_digest" ]; then
        ASSET_DIGEST="$sums_digest"
        ASSET_DIGEST_STATE="found"
    elif [ -n "$api_digest" ]; then
        ASSET_DIGEST="$api_digest"
        ASSET_DIGEST_STATE="found"
    elif [ "$RELEASE_SUMS_STATE" = "absent" ] && [ -n "$GITHUB_RELEASES_RESPONSE" ] && \
         ! json_has_asset_digests "$GITHUB_RELEASES_RESPONSE"; then
        ASSET_DIGEST_STATE="none"
    fi
    return 0
}

# verify_release_download <version> <asset> <file> <label> [fallback]
#   Checks a downloaded asset of release v<version> against what the release
#   publishes for it. A digest that does not match, or two sources that
#   disagree, stop the installer (the file is deleted). A checksum that
#   cannot be read, or that the release does not publish, stops it too -- or,
#   with "fallback", sets VERIFY_ERROR and returns 1 for a caller that has
#   another way to install.
verify_release_download() {
    local version="$1"
    local asset="$2"
    local file="$3"
    local label="$4"
    local on_failure="${5:-stop}"
    local actual="" advice=""
    VERIFY_ERROR=""
    resolve_asset_digest "$version" "$asset"
    case "$ASSET_DIGEST_STATE" in
        found)
            actual=$(compute_sha256 "$file" 2>/dev/null | tr 'A-F' 'a-f' | tr -d ' ' || true)
            if [ -z "$actual" ]; then
                rm -f "$file"
                error "Cannot compute the sha256 of the ${label} download ${asset} (no sha256sum, shasum or certutil): not installing an unverified file."
            fi
            if [ "$actual" != "$ASSET_DIGEST" ]; then
                rm -f "$file"
                error "Checksum verification failed for ${label} artifact ${asset}: the download's sha256 is ${actual}, release v${version} publishes ${ASSET_DIGEST} (${ASSET_DIGEST_DETAIL}). Not installing it."
            fi
            info "Release checksum verified for ${label} artifact ${asset} (${ASSET_DIGEST_DETAIL})."
            return 0
            ;;
        conflict)
            rm -f "$file"
            error "Release v${version} publishes two different checksums for ${asset}: its SHA256SUMS and GitHub's asset digest disagree (the asset may have been replaced after its checksum was published). Not installing it."
            ;;
        none)
            advice="that release is too old to publish one: install a later version"
            ;;
        *)
            advice="run the installer again in a few minutes (a release that is still being published lists a new asset in its SHA256SUMS shortly after uploading it)"
            ;;
    esac
    rm -f "$file"
    VERIFY_ERROR="Cannot verify ${asset} of v${version}: ${ASSET_DIGEST_DETAIL}. Not installing a download that cannot be checked against the checksum its release publishes; ${advice}."
    if [ "$on_failure" = "fallback" ]; then
        warn "$VERIFY_ERROR"
        return 1
    fi
    error "$VERIFY_ERROR"
}

check_file_checksum() {
    local file="$1"
    local expected="$2"
    if [ -z "$file" ] || [ -z "$expected" ]; then
        return 2
    fi
    if [ ! -f "$file" ]; then
        return 2
    fi
    local actual
    actual=$(compute_sha256 "$file" 2>/dev/null || true)
    if [ -z "$actual" ]; then
        return 2
    fi
    if [ "$actual" = "$expected" ]; then
        return 0
    fi
    return 1
}

# prepare_binary_artifact <platform> <libc flavor>
#   Sets ARTIFACT_VERSION, ARTIFACT_NAME, ARTIFACT_URL, ARTIFACT_EXT, the
#   previous release's ARTIFACT_SECONDARY_NAME / ARTIFACT_SECONDARY_URL when
#   the release feed named it, and ARTIFACT_DIGEST, the sha256 the latest
#   release publishes for its binary (resolve_asset_digest; empty when it
#   cannot be read, which a download then refuses). Returns 1,
#   with LATEST_LOOKUP_ERROR saying what did not answer, when the latest
#   release cannot be determined: the caller decides whether that stops the
#   install (a binary download) or not (reusing an installed binary).
prepare_binary_artifact() {
    local platform="$1"
    local libc_flavor="$2"
    ARTIFACT_EXT=""
    local suffix=""
    local version=""

    case "$platform" in
        linux)
            if ! suffix=$(determine_linux_suffix "$LINUX_ARCH_NORMALIZED" "$libc_flavor"); then
                if [ "$libc_flavor" = "musl" ]; then
                    error "There is no EDAMAME Posture for this computer: the build for Alpine (musl) exists for x86_64 and aarch64, and this one is $LINUX_ARCH_NORMALIZED. Nothing was installed."
                fi
                error "There is no EDAMAME Posture for this computer: unsupported Linux architecture $LINUX_ARCH_NORMALIZED. Nothing was installed."
            fi
            ;;
        macos)
            # The raw universal binary is killed at launch (see
            # install_macos_via_pkg) and is not published from 2.0.3.
            error "There is no raw macOS binary to install: EDAMAME Posture installs on macOS from its PKG only"
            ;;
        windows)
            suffix="x86_64-pc-windows-msvc"
            ARTIFACT_EXT=".exe"
            ;;
        *)
            error "Unsupported platform for binary installation: $platform"
            ;;
    esac

    ARTIFACT_VERSION=""
    ARTIFACT_NAME=""
    ARTIFACT_URL=""
    ARTIFACT_SECONDARY_URL=""
    ARTIFACT_SECONDARY_NAME=""
    ARTIFACT_DIGEST=""
    LATEST_LOOKUP_ERROR=""
    # All binaries include version number in the filename
    if fetch_latest_release_tag && [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
        version="$LATEST_RELEASE_TAG_PRIMARY"
    else
        version=$(fetch_latest_version)
    fi
    if [ -z "$version" ]; then
        LATEST_LOOKUP_ERROR="Could not determine the latest EDAMAME Posture release: $(latest_release_lookup_failure). $(no_version_fallback_hint)"
        return 1
    fi
    ARTIFACT_VERSION="$version"

    if [ "$CONFIG_DEBUG_BUILD" = "true" ]; then
        ARTIFACT_NAME="edamame_posture-${version}-${suffix}-debug${ARTIFACT_EXT}"
        ARTIFACT_URL="${REPO_BASE_URL}/releases/download/v${version}/${ARTIFACT_NAME}"
    else
        ARTIFACT_NAME="edamame_posture-${version}-${suffix}${ARTIFACT_EXT}"
        ARTIFACT_URL="${REPO_BASE_URL}/releases/download/v${version}/${ARTIFACT_NAME}"
        # The release before the latest one, when the release feed named it:
        # it stands in while the latest release is still uploading its assets.
        if [ -n "$LATEST_RELEASE_TAG_SECONDARY" ] && [ "$LATEST_RELEASE_TAG_SECONDARY" != "$version" ]; then
            ARTIFACT_SECONDARY_NAME="edamame_posture-${LATEST_RELEASE_TAG_SECONDARY}-${suffix}${ARTIFACT_EXT}"
            ARTIFACT_SECONDARY_URL="${REPO_BASE_URL}/releases/download/v${LATEST_RELEASE_TAG_SECONDARY}/${ARTIFACT_SECONDARY_NAME}"
        fi
    fi

    resolve_asset_digest "$version" "$ARTIFACT_NAME"
    ARTIFACT_DIGEST="$ASSET_DIGEST"
    return 0
}

# binary_install_failed <on_failure> <message>: a binary install that cannot
# go on. "fallback" (the caller has a package manager to try next) warns and
# lets the caller return 1; anything else stops the installer.
binary_install_failed() {
    BINARY_INSTALL_ERROR="$2"
    if [ "$1" = "fallback" ]; then
        warn "$BINARY_INSTALL_ERROR"
        return 0
    fi
    error "$BINARY_INSTALL_ERROR"
}

# install_binary_release <platform> <libc flavor> [fallback]
#   Downloads and installs the latest release's binary (or the previous
#   release's while the latest one's is missing). When that cannot be done --
#   the latest release cannot be determined, or no binary can be downloaded --
#   it stops the installer with the reason; with "fallback" it warns, sets
#   BINARY_INSTALL_ERROR and returns 1 instead, for a caller that tries a
#   package manager next. It never installs an older hardcoded release.
# fetch_release_package <asset>: downloads a package asset of release
# v$CONFIG_VERSION into a new directory and checks it against the checksum the
# release publishes (verify_release_download). Sets RELEASE_PACKAGE_FILE and
# RELEASE_PACKAGE_DIR (the caller removes the directory). Status 1 when it is
# not downloaded or its checksum cannot be read; a checksum that does not
# match stops the installer.
RELEASE_PACKAGE_FILE=""
RELEASE_PACKAGE_DIR=""
fetch_release_package() {
    local asset="$1"
    RELEASE_PACKAGE_FILE=""
    RELEASE_PACKAGE_DIR=$(mktemp -d) || return 1
    # apt reads the file as its own unprivileged user.
    chmod 755 "$RELEASE_PACKAGE_DIR" 2>/dev/null || true
    if ! download_file "${REPO_BASE_URL}/releases/download/v${CONFIG_VERSION}/${asset}" "$RELEASE_PACKAGE_DIR/$asset"; then
        warn "Could not download ${asset} from release v${CONFIG_VERSION}."
        rm -rf "$RELEASE_PACKAGE_DIR"
        return 1
    fi
    if ! verify_release_download "$CONFIG_VERSION" "$asset" "$RELEASE_PACKAGE_DIR/$asset" "package" fallback; then
        rm -rf "$RELEASE_PACKAGE_DIR"
        return 1
    fi
    chmod 644 "$RELEASE_PACKAGE_DIR/$asset" 2>/dev/null || true
    RELEASE_PACKAGE_FILE="$RELEASE_PACKAGE_DIR/$asset"
}

install_binary_release() {
    local platform="$1"
    local libc_flavor="$2"
    local on_failure="${3:-stop}"
    BINARY_INSTALL_ERROR=""
    if ! prepare_binary_artifact "$platform" "$libc_flavor"; then
        binary_install_failed "$on_failure" "$LATEST_LOOKUP_ERROR"
        return 1
    fi

    local tmp_bin
    tmp_bin=$(mktemp)

    local target_dir="$INSTALL_DIR"
    if [ -z "$target_dir" ]; then
        target_dir="$HOME"
    fi

    local target_name="edamame_posture${ARTIFACT_EXT}"
    local target_path="$target_dir/$target_name"
    local download_digest="$ARTIFACT_DIGEST"
    local download_label="latest release"
    local download_version="$ARTIFACT_VERSION"
    local download_name="$ARTIFACT_NAME"
    local compare_existing_with_download="true"

    local existing_binary_mode="none"
    if [ -f "$target_path" ]; then
        info "Existing binary detected at $target_path; verifying checksum before deciding to reuse."
        log_file_metadata "$target_path" "existing edamame_posture binary" "$download_digest"
        existing_binary_mode="verify"
    fi

    if [ "$existing_binary_mode" = "verify" ]; then
        if [ -n "$download_digest" ]; then
            if check_file_checksum "$target_path" "$download_digest"; then
                info "Existing binary matches release checksum; reusing cached binary."
                log_core_info_for_binary "$target_path" "existing edamame_posture binary"
                FINAL_BINARY_PATH="$target_path"
                BINARY_PATH="$target_path"
                if [ -z "$INSTALL_METHOD" ] || [ "$INSTALL_METHOD" = "binary" ]; then
                    INSTALL_METHOD="existing-binary"
                fi
                INSTALLED_VIA_PACKAGE_MANAGER="false"
                BINARY_ALREADY_PRESENT="true"
                rm -f "$tmp_bin"
                return 0
            else
                local digest_status=$?
                if [ "$digest_status" -eq 1 ]; then
                    warn "Existing binary checksum does not match release digest; will compare against downloaded binary before replacing."
                else
                    warn "Unable to verify existing binary against release digest; falling back to download comparison."
                fi
            fi
        else
            warn "Release checksum unavailable for ${ARTIFACT_NAME}; falling back to download comparison."
        fi
    fi

    info "Downloading binary from ${ARTIFACT_URL}"
    if ! download_file "$ARTIFACT_URL" "$tmp_bin"; then
        local downloaded="false"
        if [ -n "$ARTIFACT_SECONDARY_URL" ]; then
            warn "Primary binary download failed (URL: ${ARTIFACT_URL}), attempting the previous release..."
            info "Attempting previous release tag at ${ARTIFACT_SECONDARY_URL}"
            if download_file "$ARTIFACT_SECONDARY_URL" "$tmp_bin"; then
                info "Downloaded EDAMAME Posture from previous release tag."
                download_label="previous release"
                download_digest=""
                download_version="$LATEST_RELEASE_TAG_SECONDARY"
                download_name="$ARTIFACT_SECONDARY_NAME"
                downloaded="true"
            else
                warn "Previous release tag download failed (URL: ${ARTIFACT_SECONDARY_URL})"
            fi
        fi
        if [ "$downloaded" = "false" ]; then
            rm -f "$tmp_bin"
            # No fallback to an older hardcoded release: it installed a
            # posture months behind the one this installer was released with.
            if [ -n "$ARTIFACT_SECONDARY_URL" ]; then
                binary_install_failed "$on_failure" "Failed to download EDAMAME Posture ${ARTIFACT_VERSION} from ${ARTIFACT_URL}, or the previous release from ${ARTIFACT_SECONDARY_URL}. $(no_version_fallback_hint)"
            else
                binary_install_failed "$on_failure" "Failed to download EDAMAME Posture ${ARTIFACT_VERSION} from ${ARTIFACT_URL}. $(no_version_fallback_hint)"
            fi
            return 1
        fi
    fi

    log_file_metadata "$tmp_bin" "downloaded ${download_label} binary" "$download_digest"

    # Against the SHA256SUMS or GitHub digest the release publishes: a
    # mismatch stops, and so does a checksum that cannot be read.
    if ! verify_release_download "$download_version" "$download_name" "$tmp_bin" "$download_label" "$on_failure"; then
        BINARY_INSTALL_ERROR="$VERIFY_ERROR"
        return 1
    fi

    if [ "$platform" != "windows" ]; then
        chmod +x "$tmp_bin" || true
    fi

    if [ "$existing_binary_mode" = "verify" ]; then
        if [ "$compare_existing_with_download" = "true" ] && files_have_same_checksum "$target_path" "$tmp_bin"; then
            info "Existing binary matches latest download; reusing cached binary."
            FINAL_BINARY_PATH="$target_path"
            BINARY_PATH="$target_path"
            if [ -z "$INSTALL_METHOD" ] || [ "$INSTALL_METHOD" = "binary" ]; then
                INSTALL_METHOD="existing-binary"
            fi
            INSTALLED_VIA_PACKAGE_MANAGER="false"
            BINARY_ALREADY_PRESENT="true"
            rm -f "$tmp_bin"
            return 0
        fi
        info "Existing binary differs from release; refreshing with new binary."
        stop_existing_posture || true
        rm -f "$target_path" || warn "Failed to remove existing binary at $target_path"
    fi

    if [ "$platform" = "windows" ]; then
        mkdir -p "$target_dir"
        cp "$tmp_bin" "$target_path"
        chmod +x "$target_path" 2>/dev/null || true
    else
        if [ -n "$SUDO" ]; then
            $SUDO mkdir -p "$target_dir"
            if command -v install >/dev/null 2>&1; then
                $SUDO install -m 755 "$tmp_bin" "$target_path"
            else
                $SUDO cp "$tmp_bin" "$target_path"
                $SUDO chmod 755 "$target_path"
            fi
        else
            mkdir -p "$target_dir"
            if command -v install >/dev/null 2>&1; then
                install -m 755 "$tmp_bin" "$target_path"
            else
                cp "$tmp_bin" "$target_path"
                chmod 755 "$target_path"
            fi
        fi
    fi

    rm -f "$tmp_bin"

    FINAL_BINARY_PATH="$target_path"
    BINARY_PATH="$target_path"
    INSTALL_METHOD="binary"
    INSTALLED_VIA_PACKAGE_MANAGER="false"
    info "Binary installed at $target_path"
}

# Deprecated: ci_stop_services() is no longer used
# GitHub Action manages daemon lifecycle explicitly via start/stop commands
# Keeping stub for backward compatibility with old install.sh versions
ci_stop_services() {
    return 0
}

write_state_file() {
    if [ -z "$STATE_FILE" ] || [ "$STATE_FILE_WRITTEN" = "true" ]; then
        return 0
    fi
    if { [ -z "$BINARY_PATH" ] || [ ! -e "$BINARY_PATH" ]; } && command -v edamame_posture >/dev/null 2>&1; then
        BINARY_PATH=$(command -v edamame_posture 2>/dev/null || true)
    fi
    local state_dir state_binary_path
    state_dir=$(dirname "$STATE_FILE")
    mkdir -p "$state_dir" 2>/dev/null || true
    # The action sources this file, where an unquoted backslash is dropped:
    # Chocolatey's C:\ProgramData\chocolatey\bin path was read as
    # C:ProgramDatachocolatey/bin. Windows and Git Bash take forward slashes.
    state_binary_path=$(printf '%s' "$BINARY_PATH" | tr '\\' '/')
    cat > "$STATE_FILE" <<EOF
binary_path=${state_binary_path}
install_method=${INSTALL_METHOD:-unknown}
installed_via_package_manager=${INSTALLED_VIA_PACKAGE_MANAGER:-false}
binary_already_present=${BINARY_ALREADY_PRESENT}
platform=${PLATFORM}
EOF
    STATE_FILE_WRITTEN="true"
}

install_linux_via_apk() {
    info "Installing via Alpine APK..."

    # The repository is added only with its signing key in place. When it is
    # not there and cannot be added, the binary is installed instead.
    if ! ensure_edamame_apk_repository; then
        warn "Skipping APK installation and falling back to direct binary download..."
        return 1
    fi

    info "Updating package list..."
    $SUDO apk update < /dev/null

    if [ -n "$CONFIG_VERSION" ]; then
        # --version: that version's package (pkgrel 1, as release_apks.yml
        # builds it). A version the repository does not hold fails here and
        # the binary of the same version is installed instead.
        info "Installing edamame-posture ${CONFIG_VERSION} (--version)..."
        if ! $SUDO apk add --no-cache --upgrade "edamame-posture=${CONFIG_VERSION}-r1" < /dev/null; then
            # Not in the repository (yet): the release pipeline tests a
            # version before it is published, and the repository receives
            # it only at the publication. The release's own package, checked
            # against the checksum the release publishes; apk checks its
            # signature against the repository key added above.
            warn "The APK repository has no edamame-posture ${CONFIG_VERSION}; installing the package of release v${CONFIG_VERSION}..."
            if ! fetch_release_package "edamame-posture-${CONFIG_VERSION}-r1-$(apk --print-arch).apk"; then
                warn "No package of release v${CONFIG_VERSION} could be installed; falling back to its binary..."
                return 1
            fi
            if ! $SUDO apk add --no-cache --upgrade "$RELEASE_PACKAGE_FILE" < /dev/null; then
                rm -rf "$RELEASE_PACKAGE_DIR"
                warn "The package of release v${CONFIG_VERSION} did not install; falling back to its binary..."
                return 1
            fi
            rm -rf "$RELEASE_PACKAGE_DIR"
        fi
    else
        info "Installing edamame-posture (upgrading if already installed)..."
        $SUDO apk add --no-cache --upgrade edamame-posture < /dev/null
    fi

    info "Installation complete!"
    BINARY_PATH=$(installed_binary_at "/usr/bin/edamame_posture")
    FINAL_BINARY_PATH="$BINARY_PATH"
}

# Determine whether dpkg's status line for edamame-posture indicates a broken install
package_state_is_broken() {
    local dpkg_line="$1"
    if [ -z "$dpkg_line" ]; then
        return 1
    fi
    local status_code="${dpkg_line%% *}"
    case "$status_code" in
        iU|iF|iH)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# The Linux service conf. A variable so the tests can point it elsewhere.
SERVICE_CONF_PATH="/etc/edamame_posture.conf"

# Remove any partially installed Debian package and repair dpkg/apt state.
# The purge deletes the conf (a dpkg conffile up to 2.0.2, removed by the
# package's postrm from 2.0.3), which holds the Hub credentials and the LLM
# key an earlier run wrote: keep a root-only copy next to it and put it back,
# so falling back to the binary does not leave the host unconfigured.
rollback_broken_deb_package() {
    warn "Removing broken edamame-posture package state..."
    _conf_backup=""
    if [ -f "$SERVICE_CONF_PATH" ]; then
        _conf_backup=$($SUDO mktemp "$SERVICE_CONF_PATH.rollback.XXXXXX" 2>/dev/null) || _conf_backup=""
        if [ -n "$_conf_backup" ] && ! $SUDO cp -p "$SERVICE_CONF_PATH" "$_conf_backup" 2>/dev/null; then
            $SUDO rm -f "$_conf_backup" 2>/dev/null || true
            _conf_backup=""
        fi
    fi
    $SUDO dpkg --remove --force-remove-reinstreq edamame-posture 2>/dev/null || true
    # The package's purge also removes what the service keeps in root's home,
    # the Hub credentials included, unless it is told that this is no removal.
    $SUDO env EDAMAME_PURGE_KEEPS_STATE=yes \
        dpkg --purge --force-remove-reinstreq edamame-posture 2>/dev/null || true
    $SUDO env EDAMAME_PURGE_KEEPS_STATE=yes \
        apt-get -o DPkg::Lock::Timeout=300 remove -y --purge edamame-posture 2>/dev/null || true
    $SUDO dpkg --configure -a 2>/dev/null || true
    $SUDO apt-get -o DPkg::Lock::Timeout=300 install -f -y 2>/dev/null || true
    if [ -n "$_conf_backup" ]; then
        if $SUDO mv -f "$_conf_backup" "$SERVICE_CONF_PATH" 2>/dev/null; then
            info "Kept the existing $SERVICE_CONF_PATH"
        else
            $SUDO rm -f "$_conf_backup" 2>/dev/null || true
        fi
    fi
}

# Whether a configured APT repository holds version $2 of package $1.
# `apt-cache show pkg=version` cannot answer: it exits 0 for a version no
# repository has as soon as the package has any other version (apt 2.8 and
# 3.2). `apt-cache madison` lists the versions the repositories hold.
apt_repository_has_version() {
    apt-cache madison "$1" 2>/dev/null < /dev/null | awk -F'|' -v want="$2" '
        { gsub(/[[:space:]]/, "", $2) }
        $2 == want { found = 1 }
        END { exit !found }'
}

# The edamame-posture version the installed desktop app (edamame-security)
# depends on, when the version $1 is older: printed, status 0. Status 1 when
# there is no app, or it runs with that version.
app_needs_newer_posture() {
    _app_state=$(dpkg-query -W -f '${Status}|${Depends}\n' edamame-security 2>/dev/null) || return 1
    case "$_app_state" in
        "install ok installed|"*) ;;
        *) return 1 ;;
    esac
    _app_needs=$(printf '%s\n' "${_app_state#*|}" | tr ',' '\n' |
        sed -n 's/^ *edamame-posture (>= *\([^)]*\)) *$/\1/p' | head -n 1)
    [ -n "$_app_needs" ] || return 1
    dpkg --compare-versions "$1" lt "$_app_needs" || return 1
    printf '%s\n' "$_app_needs"
}

# Install or upgrade the edamame-posture package without a terminal.
# --force-confdef/--force-confold: up to 2.0.2 the package ships
# /etc/edamame_posture.conf as a dpkg conffile; when the packaged one changed
# (2.0.2 added keys) and the local one was written by an earlier run, keep the
# local one. Without them dpkg stops at its conffile prompt, reads EOF from
# /dev/null and fails the upgrade, leaving the service disabled (2.0.1 ->
# 2.0.2 on self-hosted runners, 2026-09-29). From 2.0.3 the conf is not a
# conffile (postinst creates it only when missing) and the options change
# nothing; they stay for the released packages that still ship it.
# configure_service rewrites the whole conf afterwards and the daemon reads a
# missing key as its default.
# DPkg::Lock::Timeout: wait up to 5 minutes for the dpkg lock instead of
# failing at once. The running daemon's own checks install packages (the
# virtualization check installs virt-what) and so does unattended-upgrades; a
# failed upgrade falls back to a binary install next to the old package
# (install_compat, 2.0.1 package upgraded right after its service started,
# 2026-09-30). apt older than 1.9.11 ignores the option.
# --version installs that version's package (revision 1, as release_debs.yml
# builds it), a downgrade included.
# A version the repository does not hold (yet: the release pipeline tests a
# version before it is published, and the repository receives it only at the
# publication) is installed from its release's .deb, checked against the
# checksum the release publishes.
apt_install_posture_package() {
    if [ -n "$CONFIG_VERSION" ]; then
        local package="edamame-posture=${CONFIG_VERSION}-1" rc=0
        if ! apt_repository_has_version edamame-posture "${CONFIG_VERSION}-1"; then
            info "The APT repository has no ${package}; installing the package of release v${CONFIG_VERSION}..."
            fetch_release_package "edamame-posture_${CONFIG_VERSION}-1_$(dpkg --print-architecture).deb" || return 1
            package="$RELEASE_PACKAGE_FILE"
        fi
        $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y --allow-downgrades \
            -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold \
            "$package" < /dev/null || rc=$?
        [ -n "$RELEASE_PACKAGE_DIR" ] && rm -rf "$RELEASE_PACKAGE_DIR"
        return "$rc"
    fi
    $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y \
        -o Dpkg::Options::=--force-confdef \
        -o Dpkg::Options::=--force-confold \
        edamame-posture < /dev/null
}

# Refresh the EDAMAME source alone, so the up-to-date check sees a release
# published since the host's last `apt-get update` (a self-hosted runner or a
# server can hold a day-old list and stay on the previous release). Never
# fails the install.
refresh_edamame_apt_source() {
    [ -f "$EDAMAME_APT_LIST" ] || return 0
    edamame_apt_update -qq \
        -o Dir::Etc::sourcelist=sources.list.d/edamame.list \
        -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 || true
}

apt_package_installed() {
    local pkg="$1"
    if ! command -v dpkg >/dev/null 2>&1; then
        return 1
    fi
    dpkg -s "$pkg" >/dev/null 2>&1
}

apt_update_quietly() {
    if ! command -v apt-get >/dev/null 2>&1; then
        return 0
    fi

    edamame_apt_update -qq
}

apt_install_package_with_retry() {
    local pkg="$1"
    local max_attempts=5
    local attempt=1
    local delay_seconds=5
    local exit_code=1

    if apt_package_installed "$pkg"; then
        return 0
    fi

    while [ $attempt -le $max_attempts ]; do
        if [ $attempt -eq 1 ]; then
            apt_update_quietly || true
        fi

        set +e
        $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y "$pkg" 2>/dev/null < /dev/null
        exit_code=$?
        set -e

        if [ $exit_code -eq 0 ] && apt_package_installed "$pkg"; then
            return 0
        fi

        if [ $attempt -ge $max_attempts ]; then
            return $exit_code
        fi

        warn "Failed to install $pkg (attempt $attempt/$max_attempts, exit code: $exit_code); retrying in ${delay_seconds}s"
        apt_update_quietly || true
        sleep $delay_seconds
        attempt=$((attempt + 1))
    done

    return $exit_code
}

# Install libpcap runtime packages on Debian-based systems
ensure_libpcap_runtime() {
    if ! command -v apt-get >/dev/null 2>&1; then
        return 0
    fi

    if apt_package_installed libpcap0.8t64 || apt_package_installed libpcap0.8; then
        return 0
    fi

    if apt-cache show libpcap0.8t64 >/dev/null 2>&1 < /dev/null; then
        info "Installing libpcap runtime library (libpcap0.8t64)..."
        if ! apt_install_package_with_retry libpcap0.8t64; then
            warn "Failed to install libpcap0.8t64, falling back to libpcap0.8"
            info "Installing libpcap runtime library (libpcap0.8)..."
            apt_install_package_with_retry libpcap0.8 || return 1
        fi
    else
        info "Installing libpcap runtime library (libpcap0.8)..."
        apt_install_package_with_retry libpcap0.8 || return 1
    fi

    return 0
}

find_libpcap_shared() {
    local candidate=""
    for pkg in libpcap0.8t64 libpcap0.8; do
        if dpkg -s "$pkg" >/dev/null 2>&1; then
            candidate=$(dpkg -L "$pkg" 2>/dev/null | grep -E 'libpcap\.so([0-9\.]*)?$' | head -n1)
            if [ -n "$candidate" ] && [ -f "$candidate" ]; then
                echo "$candidate"
                return 0
            fi
        fi
    done

    if command -v ldconfig >/dev/null 2>&1; then
        candidate=$(ldconfig -p 2>/dev/null | awk '/libpcap\.so/{print $NF; exit}')
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            echo "$candidate"
            return 0
        fi
    fi

    for dir in /usr/lib /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu /lib /lib64 /lib/x86_64-linux-gnu /lib/aarch64-linux-gnu; do
        candidate=$(ls "$dir"/libpcap.so.* 2>/dev/null | head -n1)
        if [ -n "$candidate" ] && [ -f "$candidate" ]; then
            echo "$candidate"
            return 0
        fi
    done

    return 1
}

# Ensure libpcap legacy soname is available (needed on Ubuntu 20.04)
ensure_libpcap_soname() {
    if ! command -v apt-get >/dev/null 2>&1; then
        return 0
    fi

    if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libpcap\.so\.0\.8'; then
        return 0
    fi

    local latest_pcap
    if ! latest_pcap=$(find_libpcap_shared); then
        warn "Could not locate libpcap shared library for soname compatibility"
        return 1
    fi

    local pcap_dir
    pcap_dir=$(dirname "$latest_pcap")
    local target="$pcap_dir/libpcap.so.0.8"

    if [ -f "$target" ]; then
        return 0
    fi

    info "Creating libpcap compatibility symlink: $target -> $latest_pcap"
    $SUDO ln -sf "$latest_pcap" "$target"
    if command -v ldconfig >/dev/null 2>&1; then
        $SUDO ldconfig 2>/dev/null || true
    fi

    if [ ! -e "$target" ]; then
        warn "Failed to create libpcap compatibility symlink at $target"
        return 1
    fi
}

# Install GTK3/GLib runtime packages on Debian-based systems
# Required by file_icon_provider (linked via edamame_core)
ensure_gtk_runtime() {
    if ! command -v apt-get >/dev/null 2>&1; then
        return 0
    fi

    # Check if libgobject-2.0 is already available
    if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libgobject-2.0\.so\.0'; then
        return 0
    fi

    if apt-cache show libgtk-3-0t64 >/dev/null 2>&1 < /dev/null; then
        info "Installing GTK3 runtime libraries (libgtk-3-0t64)..."
        if ! $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y libgtk-3-0t64 2>/dev/null < /dev/null; then
            warn "Failed to install libgtk-3-0t64, falling back to libgtk-3-0"
            $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y libgtk-3-0 2>/dev/null < /dev/null || true
        fi
    else
        info "Installing GTK3 runtime libraries (libgtk-3-0)..."
        $SUDO apt-get -o DPkg::Lock::Timeout=300 install -y libgtk-3-0 2>/dev/null < /dev/null || true
    fi
}

# Wrapper to ensure runtime dependencies exist when using binary installs
ensure_linux_runtime_deps() {
    if [ "$PLATFORM" != "linux" ]; then
        return 0
    fi
    case "$ID" in
        "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
            ensure_libpcap_runtime || return 1
            ensure_libpcap_soname || return 1
            ensure_gtk_runtime
            ;;
    esac

    return 0
}

# Legacy alias
ensure_linux_packet_capture_support() {
    ensure_linux_runtime_deps
}

# Fix broken edamame-posture package state - remove immediately if broken
# This prevents dpkg from trying to reconfigure broken packages during other installations
fix_broken_package_state() {
    PACKAGE_STATE=$(dpkg -l 2>/dev/null | grep "edamame-posture" || echo "")
    if package_state_is_broken "$PACKAGE_STATE"; then
        warn "Detected broken edamame-posture package state (likely due to systemd unavailability)"
        warn "Removing broken package immediately to prevent blocking other installations..."
        rollback_broken_deb_package
        return 1  # Signal that package was removed
    fi
    return 0
}

# >>> EDAMAME package repositories (APT, APK) >>>
#
# This installer carries the public signing keys of the EDAMAME package
# repositories and writes them itself: no key is downloaded and no OpenPGP
# tool is needed. A repository is added only with its key in place, the key
# first. apt has the last word on a source list this installer writes: one
# on which `apt-get update` fails is taken back.
#
# Nothing that was on the host before the run is removed or rewritten here:
# no source list, no keyring, no line of apk's repositories file, no key. A
# key file that is not one an EDAMAME installer wrote is never replaced, and
# a repository that is configured in another form or in another file is left
# to its administrator.
#
# This block, between its two marker lines, is the same in the installers of
# edamame_posture and edamame_cli, which share the repositories and their
# keys. It takes `info`, `warn` and `$SUDO` from the script around it.
#
# Plain assignments: none of these is taken from the environment. They are
# variables so that the tests can point them at a scratch directory
# (tests/installer/install_repo_test.sh).
EDAMAME_APT_REPO_URL="https://edamame.s3.eu-west-1.amazonaws.com/repo"
EDAMAME_APT_KEYRING="/usr/share/keyrings/edamame.gpg"
EDAMAME_APT_LIST="/etc/apt/sources.list.d/edamame.list"
# SHA-256 of the keyring edamame_apt_keyring_bytes prints.
EDAMAME_APT_KEYRING_SHA256="1bc35d880bd117b431eb652fb5dc7b74b3f10e69b216d6128ec38e251dfb9949"
# SHA-256 (lower case, separated by spaces) of the keyrings earlier installers
# wrote and this one replaces. Empty until the repository changes its key.
#
# When the repository changes its signing key, in this order:
#   1. The installers and the packages first, long before the change. The
#      embedded keyring holds the old and the new key,
#      EDAMAME_APT_KEYRING_SHA256 is its digest, and the digest of the
#      keyring it replaces is added here: a host an earlier copy set up gets
#      the new keyring at its next run of an installer, and at the next
#      upgrade of a package (the packages carry this block, see
#      .github/scripts/repository_keys_file.sh).
#   2. Then the repository is signed by both keys. apt accepts a release
#      file signed by two keys when its keyring holds one of them, so every
#      copy of the installer works during the overlap.
#   3. Then by the new key alone. A copy older than step 1 finds that apt
#      refuses the list it wrote, takes it back and installs the binary
#      (edamame_apt_run).
# For APK the new key has a file name of its own beside EDAMAME_APK_KEY
# (EDAMAME_APK_NEXT_KEY), since a signature names its key file. The hosts hold
# both files after step 1, and the index then moves to the new key at once.
EDAMAME_APT_KEYRING_PREVIOUS_SHA256=""
EDAMAME_APK_REPO_URL="https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main"
EDAMAME_APK_KEY="/etc/apk/keys/edamame.rsa.pub"
EDAMAME_APK_REPOSITORIES="/etc/apk/repositories"
# The same two values for the key file edamame_apk_key_bytes prints.
EDAMAME_APK_KEY_SHA256="32bb30b9b83d56a84d65155c7e04095da4a554ec451627dcdd789ac4ede89d7c"
EDAMAME_APK_KEY_PREVIOUS_SHA256=""
# The key file the APK repository changes to, and its SHA-256: written beside
# the present one, ahead of the change. Both empty: there is none yet, and
# nothing is written.
EDAMAME_APK_NEXT_KEY=""
EDAMAME_APK_NEXT_KEY_SHA256=""
# How long, in seconds, an `apt-get update` waits for another program that
# uses apt (the first start of a virtual machine, unattended-upgrades).
EDAMAME_APT_LOCK_WAIT="120"
# Run state: whether the last APT setup that returned 0 wrote the keyring or
# the list (the caller then refreshes the package lists; "false" after every
# other return), whether a repository already got
# its warning in this run, why the last write failed, whether the last key
# write created the key file, and what the last line added to a list changed
# (it created the file, or the file had this size before).
# shellcheck disable=SC2034 # EDAMAME_APT_REPO_CHANGED is read by the caller
EDAMAME_APT_REPO_CHANGED="false"
EDAMAME_APT_WARNED="false"
EDAMAME_APK_WARNED="false"
EDAMAME_REPO_FAILURE=""
EDAMAME_REPO_KEY_CREATED="false"
EDAMAME_REPO_LINE_CREATED="false"
EDAMAME_REPO_LINE_SIZE=""

# The APT keyring: the repository's OpenPGP public key in binary form, the
# bytes `gpg --dearmor` gives for the key the repository serves, in base64.
edamame_apt_keyring_bytes() {
    base64 -d <<'EDAMAME_EMBEDDED_KEY'
mQGNBGetpx8BDACsLRVQyoLesPmE8OFT0VwH3Uj3WQ6eAo3Ij7cDiZDz2HyCE7ccwShO2dSgicNV
VTE66qVD29prtIM+SHmHFaaxNICGxOV7wv+lpnlSbxql0Tn8ffQ8y1EClG1zNecQynSJ8GcbtUoC
/SOTzxCpgmzcFduKk83zOKmld2tO2J/npWu8bv6D93L0wdgZ+DOhHgDCMk2Mo6/HyliNm5g5vPdf
5UBR2a2qA8TT5u9ntB+f1/CkfjwZ2aU5Nbeyom1AgA2q/v11IpLFSI1D2cIwnT0ee455x85R+b9x
gVbqvjqp9HjYRnP0lAYtfe7FXC46HdV79cKiB6mdAWx/b1SN2KXyU2EB+SEqr6IKpI5kT8ybWZLR
JB7M0eG0TbhrWEKmRUqvZg9FReTIma9/QhanCZ9CL5aMYfPH9Tc54rIu0GeFUdGXLB2u1wD8ipJe
+XEz2/8bmtSdDIksZa6+y28ifi4QpDyOgag11HqixN6+H5AbwYIjYpv1ZnixlkKpILq0wVkAEQEA
AbQlRnJhbmsgTHlvbm5ldCA8Zmx5b25uZXRAZWRhbWFtZS50ZWNoPokB0QQTAQgAOxYhBNHFi0dn
Xkhnktr7rkKiACtX8aIDBQJnracfAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEEKi
ACtX8aIDb5AL/33QPs6ELhgzMfvV7dH/+Wf1NTT0uLYvWpLAHLXkzT3cR+uVlG3Z1Mbk1VDfJFJp
rein1u4i26QKpIWFdXIhJqUeJbCxYBTcMrXrCxrS5vjl0D3g2O7cRlTdp5nZe2Ost+oYQry1KT/7
k50HN5ebPpYE3JRcqKrk+n4jUKmNyf7edEHDwRICTHcDS2zotWdpzyxQIxCyGYAjCgv4WHaHhmka
4LVjSPleYx87vfhjjCJ5vdrRwnCp6dMb2yCSzS9gahW94I8L5YKBOfu0kdnybICHpL/cXbjFp103
GL/4QdFGnyhWwMx1QpyCi3bF+0ht5uRk/ebcgoGDpjtOnEcKTkBBbFGMq2zFCPzrmTuN8p6751SC
wD4Jxjmlq8dM6hRmk9vFzYJ61cPFooak/scrwCvbHJQlUO28GM5St4pKBAlrHgy1A4hnhvPQNcvH
verVZIZXgMkZRecWlbkHX78qIDV+4h+KpA3BveulDzKEUFGKMTGUF1GmWe0UfLV/VyY6Y7kBjQRn
racfAQwAxAOd9a2kVstSFhkmc1umSsl+DBgG4npI608cPZZVI195qoNnlAjBdGtKh8V1cAnlB3Eb
VN7+4UymfoSQHZtr1wS76nJi9Hv/W/Av8Z8VPizuUP/FK0AXw6N9UN02uzdgun+xqP22CeWI3jCI
MrGWRFuJorQ92r9zbxel+yPTd36bKFjNb0ikLVSJe0AKtfcII2Bn1vMGY1OTpxQCLGcuhHdOMQvs
xnR1a57n6Ru3vvk+Yz8kiXcq3CcsxMBKnEjDDzZaaL6bWsUQeTl484GOuWOu3aI1OKnWv6L0Bw9C
5cuUk6j++UPcagDLGJL0ZIGquyNIzzBgma4CY7MHW1wIYGb403+dBgb6B46TEYESm0Frk2FtzJ07
kKb+h0EhdHMi/1pM8d0N5S436m7GagkEetzadn7LatvwKBRAcx3AU+Vq0U+5IhPj0c6FWWhahGwO
HTrdlyshTIPD2XHGwmz4OauebJU+ZA5SdR7aGd0ZTcstQarIFOH0hbURumgT9dVVABEBAAGJAbYE
GAEIACAWIQTRxYtHZ15IZ5La+65CogArV/GiAwUCZ62nHwIbDAAKCRBCogArV/GiA02LC/9nwCOy
v0hld6TyuDec/h0NJMeXtIBqOJCFPy/sxuBWZxBJGnu6dov3FfDhM9QXhwF/5TlnnQG97j/yZOFO
bM9cfLcU0B/eaC67UABOP/L+AewiMFy7IjY51RGJD+UdbBAbFdOmsuMk6AarQkqFz7JwuQWWJrNF
RHEuDvmcmcOwTCR3j3pWI6M7Ox5uiVwcEbqjd6lnxccOzZWW+9/gFbGZxYzdzCCB5Uswsk6EnSMi
iPmGVP9AbqvJ5c6nBA61bPOA1ycGL0QkC0hKiqc2BWRwDtyQ3W2F/8Z/2RENECmQymtIbRsb3/XO
vFCfZp/t6neWJvL5xKiQRWdm3mXS8AGI99EFovgSaJgJHl0nrOWIXqebbPXgS99xh0Bhc0fWw4Z3
Aum+tkgkeKEXQFt6BH0wkqvV45+uBt4PJ6USlMLilUnVtqT1+zwr1tL7AlMOmP/xdgkPsiEIWAA5
mQI6ajInIb62KnaWoa5MbsYkqswz1irfbWeBZSVfkj1jIUmxtLc=
EDAMAME_EMBEDDED_KEY
}

# The APK signing key: the public key file the repository serves.
edamame_apk_key_bytes() {
    cat <<'EDAMAME_EMBEDDED_KEY'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAxVaEyX6mgcSR0sKuF3Ol
WhgjWGBamkDeYwsOc1ap9Gf4Qg9hZp/WXCrZTmn2fH2okOBFT/sXc9qzFTIdxQWq
F624GPP6cFUbSe7lmotvHfOh9I9WXIGByw9fRT32AONqE+paGuo1VX4zkGAJjsjm
M8w48CRiqg1NbWw1otTV739HxtZMOFCeL3SDkapld5D9hJCBD6XoOGxhvjOB5avA
y0UbOioeTTlga9B5nIorLg+Zye+Uu6l+JJj8Tprmjw85bfRV1Dk7WXbgvXEsCbs+
DdeUD3kSPcJPQ/3tkunJfwGONpNnf8itu2a2ohsPD36seHYzpn4lWMhPwbYdyvHw
Ag5F81AuPkNjmIpim6ovLbOSSqVxGgS0yVrwtPVuIBzgyKT3frH9cHZGsomJpXMs
MT6RGPFyPVYq0zE8m7qLHkaGOUXt8yHBoA7Q4vQphx8IrqK/9a5fbMnoAVLMcyF7
9FQpVqsA4sIjldCZLGkyNNtqyhAKqeyCtc3SRUpJl+mt6JSUOn9nPwf63lJVCE1G
t0AVdXBXyTA9ph2f3sejCLItGRh9PTPFlIJfp3I7JxM7Cl2rWB2ddFK8fT4+n7hL
UlRbTdmV3cBHQxSwEmcjgp0zElvPiFSIryTVEUO+i9c/A4Lo1VkG4AEzMessZB7g
wLIJRcViGcZ7FurOUr40E1UCAwEAAQ==
-----END PUBLIC KEY-----
EDAMAME_EMBEDDED_KEY
}

# The APK signing key the repository changes to (EDAMAME_APK_NEXT_KEY).
edamame_apk_next_key_bytes() {
    cat <<'EDAMAME_EMBEDDED_KEY'
EDAMAME_EMBEDDED_KEY
}

# Print the SHA-256 of standard input, or of <file> when one is named: the
# file is then read with privileges, by sha256sum itself. Fails when
# sha256sum is not there or could not read the file.
edamame_repo_sha256() {
    if [ $# -gt 0 ]; then
        _repo_digest=$($SUDO sha256sum "$1" 2>/dev/null) || return 1
    else
        _repo_digest=$(sha256sum 2>/dev/null) || return 1
    fi
    _repo_digest="${_repo_digest%% *}"
    if [ "${#_repo_digest}" -ne 64 ]; then
        return 1
    fi
    printf '%s\n' "$_repo_digest"
}

# Print <file>, read as the invoking account when it can read it and with
# privileges only otherwise. Fails when the file cannot be read.
edamame_repo_cat() {
    if [ -r "$1" ]; then
        cat "$1" 2>/dev/null
    elif [ -n "$SUDO" ] && $SUDO test -r "$1" 2>/dev/null; then
        $SUDO cat "$1" 2>/dev/null
    else
        return 1
    fi
}

# Print the SHA-256 of <file>. Fails when it cannot be read or computed. A
# read with privileges is one command, never the first of a pipeline: the
# status of a pipeline is that of its last command, and a read that failed
# would give the digest, or the size, of nothing.
edamame_repo_file_sha256() {
    if [ -r "$1" ]; then
        edamame_repo_sha256 < "$1"
    elif [ -n "$SUDO" ] && $SUDO test -r "$1" 2>/dev/null; then
        edamame_repo_sha256 "$1"
    else
        return 1
    fi
}

# Print the size of <file> in bytes. Fails when it cannot be read, or when
# what wc printed does not begin with a number: the caller then writes
# nothing (edamame_repo_add_line).
edamame_repo_file_size() {
    if [ -r "$1" ]; then
        _repo_size=$(wc -c < "$1") || return 1
    elif [ -n "$SUDO" ] && $SUDO test -r "$1" 2>/dev/null; then
        _repo_size=$($SUDO wc -c "$1" 2>/dev/null) || return 1
    else
        return 1
    fi
    # Some implementations of wc put blanks before the number, and wc names
    # after it the file it was given.
    _repo_size="${_repo_size#"${_repo_size%%[! ]*}"}"
    _repo_size="${_repo_size%%[!0-9]*}"
    if [ -z "$_repo_size" ]; then
        return 1
    fi
    printf '%s\n' "$_repo_size"
}

# Print the lines of standard input that are neither blank nor comments.
edamame_repo_active_lines() {
    grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$'
}

# Print the state of the key file <path>, given the SHA-256 of the embedded
# bytes and the SHA-256 of the earlier files of ours:
#   absent    no file, or an empty one
#   good      the embedded bytes, in a file every account can read
#   mode      the embedded bytes, in a file other accounts cannot read
#   previous  a file an earlier installer wrote, which this one replaces
#   other     anything else, whatever it holds: left as it is
#   unread    a file that could not be read or checked: left as it is
# A directory is "other". So is a symbolic link, unless the file it leads to
# is good: a link is the administrator's, it is never replaced and nothing is
# written or changed through it. The comparison is on the whole digest.
edamame_repo_key_state() {
    _repo_link="false"
    if [ -L "$1" ]; then
        _repo_link="true"
        if [ ! -f "$1" ] || [ ! -s "$1" ]; then
            echo "other"
            return 0
        fi
    elif [ ! -e "$1" ]; then
        echo "absent"
        return 0
    elif [ ! -f "$1" ]; then
        echo "other"
        return 0
    elif [ ! -s "$1" ]; then
        echo "absent"
        return 0
    fi
    _repo_sum=$(edamame_repo_file_sha256 "$1") || _repo_sum=""
    if [ -z "$_repo_sum" ]; then
        echo "unread"
    elif [ "$_repo_sum" = "$2" ]; then
        case "$(ls -lLd "$1" 2>/dev/null)" in
            -??????r*)
                echo "good"
                ;;
            *)
                if [ "$_repo_link" = "true" ]; then
                    echo "other"
                else
                    echo "mode"
                fi
                ;;
        esac
    else
        if [ "$_repo_link" != "true" ]; then
            for _repo_previous in $3; do
                if [ "$_repo_sum" = "$_repo_previous" ]; then
                    echo "previous"
                    return 0
                fi
            done
        fi
        echo "other"
    fi
}

# Write the bytes <producer> prints as the key file <path>, whose SHA-256
# must be <sha256>. The bytes are checked before anything is written (a cut
# or altered script, a missing or broken base64), and again in a temporary
# file beside the target (a short write), which is then renamed over the
# target: the target is never read half-written, and it is read once more in
# place. On failure EDAMAME_REPO_FAILURE says why and the target is as it
# was.
edamame_repo_key_write() {
    _repo_sum=$("$1" 2>/dev/null | edamame_repo_sha256) || _repo_sum=""
    if [ -z "$_repo_sum" ] || [ "$_repo_sum" != "$3" ]; then
        EDAMAME_REPO_FAILURE="this installer could not reproduce the signing key it carries (it needs base64 and sha256sum, and a complete copy of itself)"
        return 1
    fi
    _repo_tmp=$($SUDO mktemp "$2.XXXXXX" 2>/dev/null) || _repo_tmp=""
    if [ -z "$_repo_tmp" ]; then
        EDAMAME_REPO_FAILURE="could not write $2"
        return 1
    fi
    if ! "$1" 2>/dev/null | $SUDO tee "$_repo_tmp" >/dev/null 2>&1 ||
        ! $SUDO chmod 644 "$_repo_tmp" 2>/dev/null ||
        [ "$(edamame_repo_file_sha256 "$_repo_tmp")" != "$3" ] ||
        ! $SUDO mv -f "$_repo_tmp" "$2" 2>/dev/null; then
        $SUDO rm -f "$_repo_tmp" 2>/dev/null || true
        EDAMAME_REPO_FAILURE="could not write $2"
        return 1
    fi
    if [ "$(edamame_repo_key_state "$2" "$3" "")" != "good" ]; then
        EDAMAME_REPO_FAILURE="$2 does not hold the signing key after it was written"
        return 1
    fi
}

# Bring the key file <path>, in <state>, to the embedded bytes: <producer>
# <path> <sha256> <state>. Only a file that is absent, previous or good in the
# wrong mode is written or changed. EDAMAME_REPO_KEY_CREATED is "true" when
# there was no file before.
edamame_repo_key_settle() {
    EDAMAME_REPO_KEY_CREATED="false"
    case "$4" in
        good)
            return 0
            ;;
        mode)
            if ! $SUDO chmod 644 "$2" 2>/dev/null; then
                EDAMAME_REPO_FAILURE="could not make $2 readable by every account"
                return 1
            fi
            return 0
            ;;
        absent | previous)
            _repo_created="false"
            if [ ! -e "$2" ]; then
                _repo_created="true"
            fi
            edamame_repo_key_write "$1" "$2" "$3" || return 1
            EDAMAME_REPO_KEY_CREATED="$_repo_created"
            return 0
            ;;
    esac
    EDAMAME_REPO_FAILURE="$2 is not a file this installer writes"
    return 1
}

# Add <line> to <file>, on a line of its own. A file that exists is appended
# to, so that its other lines, its mode, its owner and a symbolic link are
# kept; a new one is made readable by every account, through a temporary file
# beside it. The line is then read back. Fails, with the reason in
# EDAMAME_REPO_FAILURE, when the line is not there on a line of its own; the
# caller then takes back what a write that failed or stopped half way left
# (edamame_repo_take_back). Nothing is written to a path that is not a
# regular file: a write to a FIFO nobody reads would never return.
#
# One privileged command at a time: the last byte of the file is read before
# the append starts, not inside the pipeline that feeds it. Two sudo processes
# alive at once can both ask for a password on one terminal, where the run
# then stops or shows the password typed.
edamame_repo_add_line() {
    EDAMAME_REPO_LINE_CREATED="false"
    EDAMAME_REPO_LINE_SIZE=""
    EDAMAME_REPO_FAILURE="could not write $1"
    if [ -e "$1" ] && [ ! -f "$1" ]; then
        EDAMAME_REPO_FAILURE="$1 is not a regular file"
        return 1
    fi
    if [ -e "$1" ] || [ -L "$1" ]; then
        if [ -e "$1" ]; then
            EDAMAME_REPO_LINE_SIZE=$(edamame_repo_file_size "$1") || return 1
        else
            # A link that leads nowhere: the append creates its target.
            EDAMAME_REPO_LINE_SIZE="0"
        fi
        # The last byte; nothing when it is a line end or when the read
        # failed. An entry then written behind a last line without a line end
        # does not read back as a line of its own, and the add fails.
        _repo_last=""
        if [ "$EDAMAME_REPO_LINE_SIZE" -gt 0 ]; then
            _repo_last=$(edamame_repo_cat "$1" | tail -c 1) || _repo_last=""
        fi
        _repo_appended="true"
        if [ -n "$_repo_last" ]; then
            printf '\n%s\n' "$2"
        else
            printf '%s\n' "$2"
        fi | $SUDO tee -a "$1" >/dev/null 2>&1 || _repo_appended="false"
        if [ "$_repo_appended" = "true" ] && edamame_repo_cat "$1" | grep -q -x -F -- "$2"; then
            return 0
        fi
    else
        _repo_tmp=$($SUDO mktemp "$1.XXXXXX" 2>/dev/null) || _repo_tmp=""
        if [ -z "$_repo_tmp" ]; then
            return 1
        fi
        if ! printf '%s\n' "$2" | $SUDO tee "$_repo_tmp" >/dev/null 2>&1 ||
            ! $SUDO chmod 644 "$_repo_tmp" 2>/dev/null ||
            ! $SUDO mv -f "$_repo_tmp" "$1" 2>/dev/null; then
            $SUDO rm -f "$_repo_tmp" 2>/dev/null || true
            return 1
        fi
        EDAMAME_REPO_LINE_CREATED="true"
        if edamame_repo_cat "$1" | grep -q -x -F -- "$2"; then
            return 0
        fi
    fi
    return 1
}

# Take back what the last edamame_repo_add_line wrote to <file>, whether it
# succeeded or not. A file it created is removed. One it appended to is cut
# back, in place, to the size it had: its other lines, its mode, its owner
# and a symbolic link are kept, and the target a link that led nowhere got is
# left empty. The cut is by size: a line another program appended to the file
# after this run's line (while apt was asked about the list) goes with it.
# Nothing is done when it wrote nothing (it stopped before its first write).
# Fails when the file is not as it was afterwards.
edamame_repo_drop_line() {
    if [ "$EDAMAME_REPO_LINE_CREATED" = "true" ]; then
        $SUDO rm -f "$1" 2>/dev/null || true
        if [ -e "$1" ] || [ -L "$1" ]; then
            return 1
        fi
        return 0
    fi
    if [ -z "$EDAMAME_REPO_LINE_SIZE" ]; then
        return 0
    fi
    if [ ! -e "$1" ]; then
        return 0
    fi
    _repo_now=$(edamame_repo_file_size "$1") || return 1
    if [ "$_repo_now" -gt "$EDAMAME_REPO_LINE_SIZE" ]; then
        $SUDO dd if=/dev/null of="$1" bs=1 seek="$EDAMAME_REPO_LINE_SIZE" >/dev/null 2>&1 || true
        _repo_now=$(edamame_repo_file_size "$1") || return 1
    fi
    [ "$_repo_now" -eq "$EDAMAME_REPO_LINE_SIZE" ]
}

# Take back what this run wrote for a repository whose list <list> could not
# be written, or was refused: the line of the last edamame_repo_add_line,
# then the key file <key> when this run created it. The key goes only when
# the list is as it was: an entry that could not be taken out keeps the key
# it names. Fails when the list is not as it was.
edamame_repo_take_back() {
    edamame_repo_drop_line "$1" || return 1
    if [ "$EDAMAME_REPO_KEY_CREATED" = "true" ]; then
        $SUDO rm -f "$2" 2>/dev/null || true
    fi
}

# ── APT ──────────────────────────────────────────────────────────

# One warning for the APT repository in a run.
edamame_apt_warn() {
    if [ "$EDAMAME_APT_WARNED" != "true" ]; then
        warn "$1"
    fi
    EDAMAME_APT_WARNED="true"
}

# Classify the EDAMAME source list by its active lines:
#   absent    no file, or an empty one
#   inactive  no active line: every entry is commented out
#   ours      every active line names the EDAMAME repository and the EDAMAME
#             keyring: the list this installer writes
#   managed   an active line names the EDAMAME repository in another form
#             (another keyring, http, other entries beside it)
#   foreign   active lines, none of which names the EDAMAME repository
#   unread    a file that could not be read, or a path that is not a regular
#             file (a directory, a FIFO, a device, a link to one): left as
#             it is, and never opened
# The repository is matched on its host and path, whatever the scheme.
edamame_apt_own_list_state() {
    if [ -e "$EDAMAME_APT_LIST" ] && [ ! -f "$EDAMAME_APT_LIST" ]; then
        echo "unread"
        return 0
    fi
    if [ ! -s "$EDAMAME_APT_LIST" ]; then
        echo "absent"
        return 0
    fi
    if ! _apt_text=$(edamame_repo_cat "$EDAMAME_APT_LIST"); then
        echo "unread"
        return 0
    fi
    _apt_entries=$(printf '%s\n' "$_apt_text" | edamame_repo_active_lines) || true
    if [ -z "$_apt_entries" ]; then
        echo "inactive"
    elif ! printf '%s\n' "$_apt_entries" | grep -q -F "${EDAMAME_APT_REPO_URL#*://}"; then
        echo "foreign"
    elif printf '%s\n' "$_apt_entries" | grep -v -F "$EDAMAME_APT_REPO_URL" | grep -q .; then
        echo "managed"
    elif printf '%s\n' "$_apt_entries" | grep -v -F "signed-by=$EDAMAME_APT_KEYRING" | grep -q .; then
        echo "managed"
    else
        echo "ours"
    fi
}

# Read a file of sources in the deb822 format on standard input and print
# how it names the EDAMAME repository: "enabled" when a stanza apt uses names
# it, "disabled" when every stanza that names it is switched off (Enabled
# with one of the values apt reads as no; of several Enabled fields the last
# one counts, as for apt), nothing when no stanza names it. A line of blanks
# ends a stanza here, and not for apt: the fields after it are then not read
# as part of the stanza, which can only find a repository in use that apt
# has switched off, and then nothing is written.
edamame_apt_stanzas() {
    awk -v repo="${EDAMAME_APT_REPO_URL#*://}" '
        function stanza_end() {
            if (names && off) {
                disabled = 1
            } else if (names) {
                enabled = 1
            }
            names = 0
            off = 0
        }
        /^[ \t]*$/ { stanza_end(); next }
        /^#/ { next }
        {
            if (index($0, repo) > 0) {
                names = 1
            }
            if (tolower($0) ~ /^enabled[ \t]*:/) {
                off = (tolower($0) ~ /^enabled[ \t]*:[ \t]*(no|false|off|0|without|disable)[ \t]*$/)
            }
        }
        END {
            stanza_end()
            if (enabled) {
                print "enabled"
            } else if (disabled) {
                print "disabled"
            }
        }'
}

# The same, looking further when the list is not in use: the repository is
# "managed" when an active line of another source apt reads names it (the
# other files of the directory, in either format, and sources.list). A
# second entry for one repository gives apt a duplicate, and with another
# Signed-By value apt refuses every source of the host. When the only files
# that name it are deb822 files whose stanzas for it are all switched off,
# the state is "disabled <file>", with the first of them: the administrator
# switched the repository off, and it is not switched on again here.
edamame_apt_list_state() {
    _apt_state=$(edamame_apt_own_list_state)
    case "$_apt_state" in
        ours | managed | unread)
            echo "$_apt_state"
            return 0
            ;;
    esac
    _apt_dir=$(dirname "$EDAMAME_APT_LIST")
    _apt_disabled=""
    for _apt_other in "$_apt_dir"/*.list "$_apt_dir"/*.sources "$(dirname "$_apt_dir")/sources.list"; do
        if [ "$_apt_other" = "$EDAMAME_APT_LIST" ] || [ ! -f "$_apt_other" ]; then
            continue
        fi
        if ! edamame_repo_cat "$_apt_other" | edamame_repo_active_lines | grep -q -F "${EDAMAME_APT_REPO_URL#*://}"; then
            continue
        fi
        case "$_apt_other" in
            *.sources)
                if [ "$(edamame_repo_cat "$_apt_other" | edamame_apt_stanzas 2>/dev/null)" = "disabled" ]; then
                    if [ -z "$_apt_disabled" ]; then
                        _apt_disabled="$_apt_other"
                    fi
                    continue
                fi
                ;;
        esac
        echo "managed"
        return 0
    done
    if [ -n "$_apt_disabled" ]; then
        echo "disabled $_apt_disabled"
        return 0
    fi
    echo "$_apt_state"
}

# Run `apt-get update` with the arguments given and return its status. When
# another program uses apt it waits, EDAMAME_APT_LOCK_WAIT seconds at most:
# DPkg::Lock::Timeout is about dpkg's lock, and an update that finds the lock
# of the package lists taken fails at once. EDAMAME_APT_UPDATE_SAID is what
# apt printed the last time it ran.
edamame_apt_update() {
    _apt_waited=0
    while :; do
        _apt_update_status=0
        EDAMAME_APT_UPDATE_SAID=$(
            LC_ALL=C
            export LC_ALL
            $SUDO apt-get update "$@" < /dev/null 2>&1
        ) || _apt_update_status=$?
        if [ "$_apt_update_status" -eq 0 ] || [ "$_apt_waited" -ge "$EDAMAME_APT_LOCK_WAIT" ]; then
            return "$_apt_update_status"
        fi
        case "$EDAMAME_APT_UPDATE_SAID" in
            *"Could not get lock "*) ;;
            *) return "$_apt_update_status" ;;
        esac
        if [ "$_apt_waited" -eq 0 ]; then
            info "Another program is using apt: waiting for it, $EDAMAME_APT_LOCK_WAIT seconds at most..."
        fi
        sleep 5
        _apt_waited=$((_apt_waited + 5))
    done
}

# Ask apt whether it accepts the EDAMAME source list: `apt-get update`
# restricted to that list, which leaves the lists of the other sources as
# they are. Status 0 when apt accepts the repository, and also when it cannot
# reach it (no network leaves warnings and status 0). Another status, the one
# apt-get gave, when apt refuses the repository, as it does when the keyring
# cannot check the signature of the repository, and when apt could not run
# the update at all, as while another package manager holds its lock for
# longer than edamame_apt_update waits.
# EDAMAME_APT_CHECK_SAID is then the first error apt printed, or empty: the
# text of its first "E: " line that holds printable ASCII only (a line with
# any other byte is passed over), cut at 200 bytes. apt runs in the C locale
# for this question, so that the text is its untranslated one. The locale is
# set inside the command substitution and not by an assignment before the
# command: with that form bash prints a warning of its own when the locale
# of the session is one the host does not have. Nothing else of what apt
# prints is kept or shown.
edamame_apt_check_list() {
    edamame_apt_update \
        -o Dir::Etc::sourcelist="$EDAMAME_APT_LIST" \
        -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 && return 0
    _apt_check_status=$?
    EDAMAME_APT_CHECK_SAID=$(printf '%s\n' "$EDAMAME_APT_UPDATE_SAID" | LC_ALL=C grep -m 1 '^E: [ -~]*$' | cut -b 4-203) || EDAMAME_APT_CHECK_SAID=""
    return "$_apt_check_status"
}

# <mode> is "setup" (make the repository usable, add it when it is nowhere)
# or "repair" (only restore the keyring of a list that is ours).
# shellcheck disable=SC2034 # EDAMAME_APT_REPO_CHANGED is read by the caller
edamame_apt_run() {
    EDAMAME_APT_REPO_CHANGED="false"
    EDAMAME_REPO_KEY_CREATED="false"
    if [ "$1" = "repair" ]; then
        _apt_list_state=$(edamame_apt_own_list_state)
        if [ "$_apt_list_state" != "ours" ]; then
            return 0
        fi
    else
        _apt_list_state=$(edamame_apt_list_state)
    fi
    case "$_apt_list_state" in
        managed | unread)
            return 0
            ;;
        foreign)
            edamame_apt_warn "EDAMAME APT repository not added: $EDAMAME_APT_LIST exists and names another repository (left as it is)"
            return 1
            ;;
        "disabled "*)
            edamame_apt_warn "EDAMAME APT repository not used: it is configured in ${_apt_list_state#disabled } and disabled there (left as it is)"
            return 1
            ;;
    esac
    _apt_key_state=$(edamame_repo_key_state "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_KEYRING_SHA256" "$EDAMAME_APT_KEYRING_PREVIOUS_SHA256")
    case "$_apt_key_state" in
        other | unread)
            # Not a keyring this installer wrote: never replaced. Under a
            # list that is ours apt decides; no list is added that would
            # point apt at a key this installer did not check.
            if [ "$_apt_list_state" = "ours" ]; then
                return 0
            fi
            edamame_apt_warn "EDAMAME APT repository not added: $EDAMAME_APT_KEYRING exists and is not the keyring this installer writes (left as it is)"
            return 1
            ;;
    esac
    if [ "$_apt_list_state" != "ours" ]; then
        info "Adding EDAMAME APT repository..."
    elif [ "$_apt_key_state" != "good" ]; then
        info "Repairing the EDAMAME APT keyring..."
    fi
    if [ "$_apt_key_state" != "good" ]; then
        if ! edamame_repo_key_settle edamame_apt_keyring_bytes "$EDAMAME_APT_KEYRING" "$EDAMAME_APT_KEYRING_SHA256" "$_apt_key_state"; then
            if [ "$_apt_list_state" != "ours" ]; then
                edamame_apt_warn "EDAMAME APT repository not added: $EDAMAME_REPO_FAILURE"
                return 1
            fi
            edamame_apt_warn "EDAMAME APT keyring not repaired: $EDAMAME_REPO_FAILURE"
            # A keyring that is in place is left to apt. Without one apt
            # cannot use the repository.
            if [ "$_apt_key_state" = "absent" ]; then
                return 1
            fi
            return 0
        fi
        EDAMAME_APT_REPO_CHANGED="true"
        info "Signing key in place ($EDAMAME_APT_KEYRING)"
    fi
    if [ "$_apt_list_state" != "ours" ]; then
        _apt_arch=$(dpkg --print-architecture 2>/dev/null) || _apt_arch=""
        if [ -z "$_apt_arch" ]; then
            _apt_arch="amd64"
        fi
        if ! edamame_repo_add_line "$EDAMAME_APT_LIST" "deb [arch=$_apt_arch signed-by=$EDAMAME_APT_KEYRING] $EDAMAME_APT_REPO_URL stable main"; then
            if edamame_repo_take_back "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING"; then
                edamame_apt_warn "EDAMAME APT repository not added: $EDAMAME_REPO_FAILURE"
            else
                edamame_apt_warn "EDAMAME APT repository: $EDAMAME_REPO_FAILURE, which may now hold an incomplete line"
            fi
            return 1
        fi
        # apt has the last word on what this run wrote. A repository it
        # refuses with the keyring this installer carries (the repository
        # changed its signing key after this copy was made) would make every
        # `apt-get update` of the host fail: the entry is taken back, and the
        # keyring with it when this run created it. The same when apt could
        # not run the update at all (another package manager holds its lock):
        # a later run adds the repository. The warning gives the status and
        # the first error apt printed, which says which of the two it was.
        _apt_check=0
        edamame_apt_check_list || _apt_check=$?
        if [ "$_apt_check" -ne 0 ]; then
            _apt_check_said="status $_apt_check${EDAMAME_APT_CHECK_SAID:+: $EDAMAME_APT_CHECK_SAID}"
            if edamame_repo_take_back "$EDAMAME_APT_LIST" "$EDAMAME_APT_KEYRING"; then
                edamame_apt_warn "EDAMAME APT repository not added: apt-get update failed on it ($_apt_check_said); if apt does not accept the signature of the repository, a newer copy of this installer is needed"
            else
                edamame_apt_warn "EDAMAME APT repository: apt-get update failed on it ($_apt_check_said), and its entry could not be taken out of $EDAMAME_APT_LIST"
            fi
            return 1
        fi
        EDAMAME_APT_REPO_CHANGED="true"
        info "Repository added ($EDAMAME_APT_LIST)"
    fi
    return 0
}

# Make sure apt can use the EDAMAME repository, before a package is installed
# from it. Returns 0 when apt is to be used: the repository was set up, was
# already there, or is configured in a form this installer leaves alone. In
# that case EDAMAME_APT_REPO_CHANGED is "true" when the keyring or the list
# was written. Returns 1, with the reason in one warning, when the repository
# is not there and was not added, was added and taken back because
# `apt-get update` failed on it, or is configured in another file and
# switched off there: the caller installs the binary instead, and
# EDAMAME_APT_REPO_CHANGED is "false" whatever the run wrote on its way.
# shellcheck disable=SC2034 # EDAMAME_APT_REPO_CHANGED is read by the caller
ensure_edamame_apt_repository() {
    edamame_apt_run setup && return 0
    EDAMAME_APT_REPO_CHANGED="false"
    return 1
}

# What every run does first: under a list this installer wrote, restore a
# keyring that is missing, empty, an earlier one of ours, or unreadable by
# apt. It reads as the invoking account, uses no network and no temporary
# directory, prints nothing when nothing is to be done, does nothing in every
# other state, and never fails.
repair_edamame_apt_repository() {
    edamame_apt_run repair || true
}

# ── APK (Alpine) ─────────────────────────────────────────────────

# One warning for the APK repository in a run.
edamame_apk_warn() {
    if [ "$EDAMAME_APK_WARNED" != "true" ]; then
        warn "$1"
    fi
    EDAMAME_APK_WARNED="true"
}

# Classify the EDAMAME entry among the active lines of apk's repositories:
#   absent   no active line names the repository
#   ours     an active line of the repositories file is the repository URL
#            alone: what this installer writes
#   managed  an active line names it in another form (a tag, http), or a file
#            of the repositories.d directory (apk-tools 3) names it
#   unread   the repositories file could not be read, or its path is not a
#            regular file (a directory, a FIFO, a device, a link to one):
#            left as it is, and never opened
edamame_apk_repo_state() {
    if [ -e "$EDAMAME_APK_REPOSITORIES" ] && [ ! -f "$EDAMAME_APK_REPOSITORIES" ]; then
        echo "unread"
        return 0
    fi
    if [ -s "$EDAMAME_APK_REPOSITORIES" ]; then
        if ! _apk_text=$(edamame_repo_cat "$EDAMAME_APK_REPOSITORIES"); then
            echo "unread"
            return 0
        fi
        _apk_entries=$(printf '%s\n' "$_apk_text" | edamame_repo_active_lines) || true
        if printf '%s\n' "$_apk_entries" | grep -q -x -F "$EDAMAME_APK_REPO_URL"; then
            echo "ours"
            return 0
        elif printf '%s\n' "$_apk_entries" | grep -q -F "${EDAMAME_APK_REPO_URL#*://}"; then
            echo "managed"
            return 0
        fi
    fi
    for _apk_other in "$(dirname "$EDAMAME_APK_REPOSITORIES")"/repositories.d/*.list; do
        if [ ! -f "$_apk_other" ]; then
            continue
        fi
        if edamame_repo_cat "$_apk_other" | edamame_repo_active_lines | grep -q -F "${EDAMAME_APK_REPO_URL#*://}"; then
            echo "managed"
            return 0
        fi
    done
    echo "absent"
}

# Write the key the repository changes to beside the present one, under an
# entry that is ours, when it is not there. A file that is there is left as it
# is, and a failure is said and is no failure of the repository: apk goes on
# with the present key.
edamame_apk_settle_next_key() {
    if [ -z "$EDAMAME_APK_NEXT_KEY" ] ||
        [ "$(edamame_repo_key_state "$EDAMAME_APK_NEXT_KEY" "$EDAMAME_APK_NEXT_KEY_SHA256" "")" != "absent" ]; then
        return 0
    fi
    if edamame_repo_key_settle edamame_apk_next_key_bytes "$EDAMAME_APK_NEXT_KEY" "$EDAMAME_APK_NEXT_KEY_SHA256" absent; then
        info "Next signing key in place ($EDAMAME_APK_NEXT_KEY)"
    else
        edamame_apk_warn "EDAMAME APK repository: its next signing key is not in place: $EDAMAME_REPO_FAILURE"
    fi
}

# <mode> is "setup" (make the repository usable, add it when it is nowhere)
# or "repair" (only restore the keys of an entry that is ours).
edamame_apk_run() {
    EDAMAME_REPO_KEY_CREATED="false"
    _apk_repo_state=$(edamame_apk_repo_state)
    case "$_apk_repo_state" in
        managed | unread)
            return 0
            ;;
        absent)
            if [ "$1" = "repair" ]; then
                return 0
            fi
            # The repository has packages for two architectures. On another
            # one its entry would be an index apk cannot fetch, at every
            # `apk update` of the host: nothing is added.
            _apk_arch=$(apk --print-arch 2>/dev/null) || _apk_arch=""
            case "$_apk_arch" in
                x86_64 | aarch64) ;;
                *)
                    edamame_apk_warn "EDAMAME APK repository not added: it has no packages for this architecture (${_apk_arch:-not reported by apk})"
                    return 1
                    ;;
            esac
            ;;
    esac
    _apk_key_state=$(edamame_repo_key_state "$EDAMAME_APK_KEY" "$EDAMAME_APK_KEY_SHA256" "$EDAMAME_APK_KEY_PREVIOUS_SHA256")
    case "$_apk_key_state" in
        mode)
            # apk reads its keys as root: the mode does not matter to it.
            _apk_key_state="good"
            ;;
        other | unread)
            # Not a key file this installer wrote: never replaced. Under an
            # entry that is ours apk decides; no entry is added beside a key
            # this installer did not check.
            if [ "$_apk_repo_state" = "ours" ]; then
                return 0
            fi
            edamame_apk_warn "EDAMAME APK repository not added: $EDAMAME_APK_KEY exists and is not the key file this installer writes (left as it is)"
            return 1
            ;;
    esac
    if [ "$_apk_repo_state" != "ours" ]; then
        info "Adding EDAMAME APK repository..."
    elif [ "$_apk_key_state" != "good" ]; then
        info "Repairing the EDAMAME APK signing key..."
    fi
    if [ "$_apk_key_state" != "good" ]; then
        if ! edamame_repo_key_settle edamame_apk_key_bytes "$EDAMAME_APK_KEY" "$EDAMAME_APK_KEY_SHA256" "$_apk_key_state"; then
            if [ "$_apk_repo_state" != "ours" ]; then
                edamame_apk_warn "EDAMAME APK repository not added: $EDAMAME_REPO_FAILURE"
                return 1
            fi
            edamame_apk_warn "EDAMAME APK signing key not repaired: $EDAMAME_REPO_FAILURE"
            # A key that is in place is left to apk. Without one apk cannot
            # use the repository.
            if [ "$_apk_key_state" = "absent" ]; then
                return 1
            fi
            return 0
        fi
        info "Signing key in place ($EDAMAME_APK_KEY)"
    fi
    if [ "$_apk_repo_state" != "ours" ]; then
        if ! edamame_repo_add_line "$EDAMAME_APK_REPOSITORIES" "$EDAMAME_APK_REPO_URL"; then
            if edamame_repo_take_back "$EDAMAME_APK_REPOSITORIES" "$EDAMAME_APK_KEY"; then
                edamame_apk_warn "EDAMAME APK repository not added: $EDAMAME_REPO_FAILURE"
            else
                edamame_apk_warn "EDAMAME APK repository: $EDAMAME_REPO_FAILURE, which may now hold an incomplete line"
            fi
            return 1
        fi
        info "Repository added ($EDAMAME_APK_REPOSITORIES)"
    fi
    edamame_apk_settle_next_key
    return 0
}

# Make sure apk can use the EDAMAME repository, before a package is installed
# from it. Returns 0 when apk is to be used: the repository was set up, was
# already there, or is configured in a form this installer leaves alone.
# Returns 1, with the reason in one warning, when the repository is not there
# and was not added (it has no packages for the architecture of the host, or
# something could not be written): the caller installs the binary instead.
ensure_edamame_apk_repository() {
    edamame_apk_run setup
}

# What every run does first: under an entry this installer wrote, restore a
# signing key that is missing, empty or an earlier one of ours. Like its APT
# counterpart it does nothing in every other state.
repair_edamame_apk_repository() {
    edamame_apk_run repair || true
}
#
# <<< EDAMAME package repositories (APT, APK) <<<

install_linux_via_apt() {
    info "Installing via APT..."
    APT_UPDATE_NEEDED="false"

    # --version below what the desktop app depends on: apt would remove the
    # app to install it, and a binary beside the package would leave two
    # versions. Nothing is changed.
    if [ -n "$CONFIG_VERSION" ] && _app_needs=$(app_needs_newer_posture "${CONFIG_VERSION}-1"); then
        error "The EDAMAME Security app on this computer needs edamame-posture ${_app_needs} or later, and --version asks for ${CONFIG_VERSION}. Nothing was changed. Install both at that version (sudo apt-get install --allow-downgrades edamame-security=${CONFIG_VERSION} edamame-posture=${CONFIG_VERSION}-1), or remove the app first."
        exit 1
    fi
    
    # Fix broken package state BEFORE any apt operations
    # This prevents dpkg errors when installing other packages
    fix_broken_package_state || true

    if ! systemd_available; then
        local init_name
        init_name=$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ' || echo "unknown")
        warn "systemd is not available in this environment (PID 1: ${init_name})"
        warn "The edamame-posture Debian package requires systemd during installation."
        warn "Skipping APT installation and falling back to direct binary download..."
        return 1
    fi

    # The repository is added only with its signing key in place. When it is
    # not there and cannot be added, the binary is installed instead.
    if ! ensure_edamame_apt_repository; then
        warn "Skipping APT installation and falling back to direct binary download..."
        return 1
    fi
    if [ "$EDAMAME_APT_REPO_CHANGED" = "true" ]; then
        APT_UPDATE_NEEDED="true"
    fi

    # Decide if we really need to refresh package lists (--version: always,
    # the version asked for may be newer than the host's lists)
    if [ -n "$CONFIG_VERSION" ]; then
        APT_UPDATE_NEEDED="true"
    elif ! dpkg -l edamame-posture 2>/dev/null | grep -q "^ii"; then
        APT_UPDATE_NEEDED="true"
    elif apt list --upgradable 2>/dev/null | grep -q "^edamame-posture/"; then
        APT_UPDATE_NEEDED="true"
    fi

    if [ "$APT_UPDATE_NEEDED" = "true" ]; then
        info "Updating package list..."
        if ! edamame_apt_update -qq; then
            warn "apt-get update failed; going on with the package lists the host has"
            printf '%s\n' "$EDAMAME_APT_UPDATE_SAID" | tail -n 5 | while IFS= read -r _apt_line; do
                warn "  apt: $_apt_line"
            done
        fi
    else
        info "Skipping apt-get update (package already installed and no upgrade detected)"
    fi

    info "Installing edamame-posture..."
    # Run apt-get install and capture output
    # Note: apt-get may return 0 even if dpkg configuration fails
    set +e
    INSTALL_OUTPUT=$(apt_install_posture_package 2>&1)
    INSTALL_EXIT_CODE=$?
    set -e
    
    # Check installation output FIRST for error messages (most immediate indicator)
    # The error appears in output even before package state updates
    if echo "$INSTALL_OUTPUT" | grep -qiE "(dpkg.*error.*processing.*package.*edamame-posture|error processing package edamame-posture|Errors were encountered.*processing.*edamame-posture|System has not been booted with systemd|Failed to connect to bus|invoke-rc\.d: could not determine current runlevel)" || [ "$INSTALL_EXIT_CODE" -ne 0 ]; then
        warn "Detected APT installation failure (exit code: $INSTALL_EXIT_CODE)"
        printf '%s\n' "$INSTALL_OUTPUT" | tail -n 15 | while IFS= read -r _apt_line; do
            warn "  apt: $_apt_line"
        done
        warn "Rolling back Debian package installation and falling back to binary download..."
        # Only the package is rolled back. The repository stays: when this
        # run added it, `apt-get update` accepted it with its signing key
        # (ensure_edamame_apt_repository); when it was there before, it is
        # left as it was. The same holds for the second fallback below.
        rollback_broken_deb_package
        
        warn "Package removed - will use binary installation fallback"
        return 1  # Signal to caller to use binary installation fallback
    fi
    
    # Give dpkg a moment to update package state after installation
    sleep 0.5
    
    # Check package state - this is a reliable secondary indicator
    # apt-get can return 0 even when dpkg configuration fails
    PACKAGE_STATE=$(dpkg -l 2>/dev/null | grep "edamame-posture" || echo "")
    
    # Check if package is in broken/unconfigured state (iU = installed but unconfigured)
    # This happens when the postinst script fails (e.g., systemd not available in containers)
    if package_state_is_broken "$PACKAGE_STATE"; then
        warn "Package is in a broken/unconfigured state - service installation failed"
        warn "This is expected in containers without systemd (e.g., Ubuntu 20.04 containers)"
        warn "Rolling back package installation and falling back to binary download..."
        
        rollback_broken_deb_package
        
        warn "Package removed - will use binary installation fallback"
        return 1  # Signal to caller to use binary installation fallback
    fi
    
    # Package is successfully installed
    if echo "$PACKAGE_STATE" | grep -q "^ii"; then
        info "Package successfully installed and configured"
    elif [ "$INSTALL_EXIT_CODE" -ne 0 ]; then
        error "Failed to install edamame-posture (exit code: $INSTALL_EXIT_CODE)"
        error "Package state: $PACKAGE_STATE"
        exit $INSTALL_EXIT_CODE
    fi

    ensure_linux_packet_capture_support

    info "Installation complete!"
    info "Configure /etc/edamame_posture.conf and restart service, or run 'edamame_posture --help'"
    BINARY_PATH=$(installed_binary_at "/usr/bin/edamame_posture")
    FINAL_BINARY_PATH="$BINARY_PATH"
}

install_windows_via_choco() {
    if ! command -v choco >/dev/null 2>&1; then
        return 1
    fi

    info "Installing via Chocolatey..."
    if choco list --local-only --exact edamame-posture 2>/dev/null | grep -q "^edamame-posture "; then
        info "edamame-posture already present via Chocolatey, attempting upgrade..."
        if ! choco upgrade edamame-posture -y 2>/dev/null < /dev/null; then
            warn "Chocolatey upgrade failed, continuing..."
        fi
    else
        if ! choco install edamame-posture -y 2>/dev/null < /dev/null; then
            warn "Chocolatey installation failed"
            return 1
        fi
    fi

    BINARY_PATH=$(installed_binary_at "${ChocolateyInstall:-C:/ProgramData/chocolatey}/bin/edamame_posture.exe")
    FINAL_BINARY_PATH="$BINARY_PATH"
    INSTALL_METHOD="chocolatey"
    INSTALLED_VIA_PACKAGE_MANAGER="true"
    info "Chocolatey installation complete"
    return 0
}

# macOS runs EDAMAME Posture only from its PKG. The binary carries the Endpoint
# Security entitlement, which macOS honours only with the provisioning profile
# embedded in the PKG's app bundle: a bare copy of it is killed at launch
# (SIGKILL, exit 137). So --force-binary installs the PKG and --debug-build the
# debug PKG, and the raw macOS binaries are not published from 2.0.3.
MACOS_PKG_ID="com.edamametechnologies.edamame-posture"
MACOS_PKG_BINARY="/Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.app/Contents/MacOS/edamame_posture"

# macos_pkg_name <version> [debug]: the PKG release asset. The posture action
# looks for "-debug.pkg" in an installer before it passes it --debug-build on
# macOS: an installer without it would install the raw debug binary.
macos_pkg_name() {
    if [ "${2:-}" = "debug" ]; then
        printf 'edamame-posture-macos-%s-debug.pkg\n' "$1"
    else
        printf 'edamame-posture-macos-%s.pkg\n' "$1"
    fi
}

# The version of the installed posture PKG (its installer receipt); empty when
# the PKG is not installed.
macos_installed_pkg_version() {
    command -v pkgutil >/dev/null 2>&1 || return 0
    pkgutil --pkg-info "$MACOS_PKG_ID" 2>/dev/null | sed -n 's/^version: //p' | head -n 1
}

# True when <path> is the PKG's bundle binary or the /usr/local/bin link to it.
macos_binary_is_from_pkg() {
    [ -e "$MACOS_PKG_BINARY" ] || return 1
    [ "$1" = "$MACOS_PKG_BINARY" ] && return 0
    [ -L "$1" ] && [ "$(readlink "$1" 2>/dev/null)" = "$MACOS_PKG_BINARY" ]
}

# True when <url> answers 2xx (after redirects).
url_exists() {
    if command -v curl >/dev/null 2>&1; then
        curl --connect-timeout 10 --max-time 30 -fsIL -o /dev/null "$1" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -q --spider --timeout=30 "$1" 2>/dev/null
    else
        return 1
    fi
}

# install_macos_via_pkg [debug]: download and install the PKG (the debug PKG
# with "debug") of the latest release; the previous release's stands in when
# its PKG is missing (a release still uploading). On failure it sets
# MACOS_PKG_ERROR to the reason and returns 1.
install_macos_via_pkg() {
    local variant="${1:-release}"
    local label=".pkg"
    [ "$variant" = "debug" ] && label="debug .pkg"
    MACOS_PKG_ERROR=""
    info "Installing via macOS ${label} (bundle with embedded ES profile)..."

    local version=""
    if fetch_latest_release_tag && [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
        version="$LATEST_RELEASE_TAG_PRIMARY"
    else
        version=$(fetch_latest_version)
    fi
    if [ -z "$version" ]; then
        MACOS_PKG_ERROR="Could not determine the latest EDAMAME Posture release: $(latest_release_lookup_failure)."
        warn "$MACOS_PKG_ERROR"
        return 1
    fi

    # A private directory: /tmp/edamame-posture-XXXXXX.pkg was not random on
    # macOS (BSD mktemp only replaces trailing X's), so two runs on one host
    # collided. The file keeps its .pkg name for installer.
    local tmp_dir
    if ! tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/edamame-posture.XXXXXX"); then
        MACOS_PKG_ERROR="Cannot create a temporary directory for the ${label}."
        warn "$MACOS_PKG_ERROR"
        return 1
    fi

    # The latest release first. The previous release (when the release feed
    # named it) stands in when its PKG is missing, which happens transiently
    # while a release_others.yml macOS upload is being rebuilt. There is no
    # older hardcoded release to fall back to, and no raw binary: macOS kills
    # it at launch without the PKG's provisioning profile.
    local candidates="$version"
    if [ -n "$LATEST_RELEASE_TAG_SECONDARY" ] && [ "$LATEST_RELEASE_TAG_SECONDARY" != "$version" ]; then
        candidates="$candidates $LATEST_RELEASE_TAG_SECONDARY"
    fi
    local candidate pkg_name="" pkg_url="" tmp_pkg="" tried=""
    for candidate in $candidates; do
        pkg_name=$(macos_pkg_name "$candidate" "$variant")
        pkg_url="${REPO_BASE_URL}/releases/download/v${candidate}/${pkg_name}"
        info "Downloading ${pkg_url}"
        if download_file "$pkg_url" "$tmp_dir/$pkg_name"; then
            tmp_pkg="$tmp_dir/$pkg_name"
            break
        fi
        rm -f "$tmp_dir/$pkg_name"
        warn "${label} not available at ${pkg_url}"
        tried="${tried:+$tried, }${pkg_url}"
    done
    if [ -z "$tmp_pkg" ]; then
        rm -rf "$tmp_dir"
        MACOS_PKG_ERROR="No ${label} could be downloaded (tried ${tried})."
        warn "$MACOS_PKG_ERROR"
        return 1
    fi

    # The PKG is checked against the checksum its release publishes before
    # installer runs it as root: a mismatch stops the installer, a checksum
    # that cannot be read fails this path (Homebrew is tried next, unless
    # --force-binary / --debug-build asked for the PKG).
    if ! verify_release_download "$candidate" "$pkg_name" "$tmp_pkg" "$label" fallback; then
        rm -rf "$tmp_dir"
        MACOS_PKG_ERROR="$VERIFY_ERROR"
        return 1
    fi

    info "Installing ${pkg_name} (requires admin privileges)..."
    # Checked explicitly: called in an `if`/`||` list, this function runs
    # without `set -e`, so a failed installer used to read as installed.
    local installer_status=0
    if [ -n "$SUDO" ]; then
        $SUDO installer -verboseR -pkg "$tmp_pkg" -target / || installer_status=$?
    else
        installer -verboseR -pkg "$tmp_pkg" -target / || installer_status=$?
    fi
    rm -rf "$tmp_dir"
    if [ "$installer_status" -ne 0 ]; then
        MACOS_PKG_ERROR="installer failed for ${pkg_name} (exit code: $installer_status)."
        warn "$MACOS_PKG_ERROR"
        return 1
    fi

    BINARY_PATH="/usr/local/bin/edamame_posture"
    FINAL_BINARY_PATH="$BINARY_PATH"
    INSTALL_METHOD="pkg"
    INSTALLED_VIA_PACKAGE_MANAGER="true"
    info "${label} installation complete (${pkg_name})"
    return 0
}

# Stop with the reason macOS has no binary fallback. $1: what failed. The last
# PKG failure (MACOS_PKG_ERROR) is named when there is one.
macos_install_failed() {
    error "Could not install $1 on macOS.${MACOS_PKG_ERROR:+ ${MACOS_PKG_ERROR}} EDAMAME Posture runs on macOS only from its PKG: the binary needs the Endpoint Security provisioning profile embedded in the PKG's app bundle, and macOS kills a bare copy at launch. $(no_version_fallback_hint) Check that github.com is reachable and that 'installer' can run with admin rights."
}

install_macos_via_brew() {
    if ! command -v brew >/dev/null 2>&1; then
        return 1
    fi

    info "Installing via Homebrew cask (.pkg with embedded ES profile)..."

    # Homebrew 6.0.0 Tap Trust: use the fully-qualified cask name so the EDAMAME
    # tap is self-trusted (and auto-tapped). A short name from an untrusted tap is
    # refused, which is why the explicit `brew tap` + short-name pattern is gone.
    if brew list --cask edamame-posture >/dev/null 2>&1; then
        info "edamame-posture already installed via Homebrew cask, attempting upgrade..."
        brew upgrade --cask edamametechnologies/tap/edamame-posture >/dev/null 2>&1 < /dev/null || true
    else
        if ! brew install --cask edamametechnologies/tap/edamame-posture >/dev/null 2>&1 < /dev/null; then
            warn "Homebrew cask installation failed"
            return 1
        fi
    fi

    BINARY_PATH=$(installed_binary_at "$(brew --prefix 2>/dev/null || echo /usr/local)/bin/edamame_posture")
    FINAL_BINARY_PATH="$BINARY_PATH"
    INSTALL_METHOD="homebrew"
    INSTALLED_VIA_PACKAGE_MANAGER="true"
    info "Homebrew cask installation complete"
    return 0
}

# The binary a package manager just installed, at its known location. The
# first edamame_posture on PATH is only the fallback: it can be another, stale
# copy (a Chocolatey package from an earlier install, a fallback in
# /usr/local/bin), and taking it verified and started that copy instead of the
# one just installed.
installed_binary_at() {
    if [ -n "$1" ] && [ -x "$1" ]; then
        printf '%s\n' "$1"
        return 0
    fi
    command -v edamame_posture 2>/dev/null || command -v edamame_posture.exe 2>/dev/null || printf '%s\n' "$1"
}

# Test hook: `EDAMAME_INSTALL_SH_LIB=1 . ./install.sh` loads the functions
# above and stops before argument parsing or any side effect
# (tests/installer/install_conf_test.sh).
if [ "${EDAMAME_INSTALL_SH_LIB:-}" = "1" ]; then
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi

# All that this script does, up to the last line of the file, which calls it
# (see edamame_install_ended). The lines keep the indentation they had.
edamame_install_main() {
EDAMAME_INSTALL_STARTED="true"

# Parse command line arguments
CONFIG_USER=""
CONFIG_DOMAIN=""
# The PIN is read from EDAMAME_PIN (or --pin-file) so it never has to be on
# a command line; --pin still works but is visible in the process list.
CONFIG_PIN="${EDAMAME_PIN:-}"
CONFIG_DEVICE_ID=""
CONFIG_AGENTIC_MODE="disabled"
CONFIG_AGENTIC_PROVIDER=""
CONFIG_AGENTIC_INTERVAL="3600"
# The LLM credential has to reach the daemon through the service conf, not the
# environment: a systemd/OpenRC unit does not inherit the shell that ran the
# installer. Without this an operator who exports EDAMAME_LLM_API_KEY and asks
# for --agentic-mode analyze gets a service with the AI assistant disabled and
# nothing adjudicated. Seeded from the environment, overridden by the flags.
CONFIG_LLM_API_KEY="${EDAMAME_LLM_API_KEY:-}"
CONFIG_LLM_BASE_URL="${EDAMAME_LLM_BASE_URL:-}"
CONFIG_LLM_MODEL="${EDAMAME_LLM_MODEL:-}"
CONFIG_LLM_REGION="${EDAMAME_LLM_REGION:-}"
CONFIG_SLACK_BOT_TOKEN=""
CONFIG_SLACK_ACTIONS_CHANNEL=""
CONFIG_SLACK_ESCALATIONS_CHANNEL=""
CONFIG_INSTALL_DIR=""
CONFIG_STATE_FILE=""
CONFIG_FORCE_BINARY="false"
CONFIG_DEBUG_BUILD="false"
CONFIG_START_LANSCAN="false"
CONFIG_START_CAPTURE="false"
CONFIG_FAIL_ON_WHITELIST="false"
CONFIG_FAIL_ON_BLACKLIST="false"
CONFIG_FAIL_ON_FINDINGS="false"
CONFIG_CANCEL_ON_VIOLATION="false"
CONFIG_INCLUDE_LOCAL_TRAFFIC="false"
CONFIG_WHITELIST=""
# The agent kill switch modes: empty means "not given", and the current
# setting stays.
CONFIG_AGENT_KILL_SWITCH_POLICY=""
CONFIG_AGENT_KILL_SWITCH_ATTACKS=""
# The AI details shared with the Hub: empty means "not given" here too.
CONFIG_EXPORT_AI_DETAILS=""
# Who names the network addresses: empty means "not given" here too.
CONFIG_NAME_LOOKUP=""
# The usage statistics and the crash reports: empty means "not given" here too.
CONFIG_USAGE_STATISTICS=""
CONFIG_CRASH_REPORTS=""
# Which option groups this run supplied. resolve_service_conf carries every
# group a run leaves out over from the current service conf, so a re-run
# (with fewer or no options) never resets the agentic mode or the key.
CONFIG_AGENTIC_MODE_SET="false"
CONFIG_AGENTIC_PROVIDER_SET="false"
CONFIG_AGENTIC_INTERVAL_SET="false"
CONFIG_NETWORK_SET="false"

while [ $# -gt 0 ]; do
    current_arg=$(normalize_cli_option "$1")
    case "$current_arg" in
        --user)
            CONFIG_USER="$2"
            shift 2
            ;;
        --domain)
            CONFIG_DOMAIN="$2"
            shift 2
            ;;
        --pin)
            warn "Note: --pin is visible in the process list; prefer the EDAMAME_PIN env var or --pin-file"
            CONFIG_PIN="$2"
            shift 2
            ;;
        --pin-file)
            CONFIG_PIN=$(read_pin_file "$2") || error "Cannot read a PIN from $2"
            shift 2
            ;;
        --device-id)
            CONFIG_DEVICE_ID="$2"
            shift 2
            ;;
        --whitelist)
            CONFIG_WHITELIST="$2"
            CONFIG_NETWORK_SET="true"
            shift 2
            ;;
        --fail-on-whitelist)
            CONFIG_FAIL_ON_WHITELIST="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --fail-on-blacklist)
            CONFIG_FAIL_ON_BLACKLIST="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --fail-on-findings)
            CONFIG_FAIL_ON_FINDINGS="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --cancel-on-violation)
            CONFIG_CANCEL_ON_VIOLATION="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --include-local-traffic)
            CONFIG_INCLUDE_LOCAL_TRAFFIC="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --agent-kill-switch-policy)
            if ! agent_kill_switch_policy_mode_valid "${2:-}"; then
                error "--agent-kill-switch-policy takes off, warn, enforce or quarantine (got '${2:-}')."
            fi
            CONFIG_AGENT_KILL_SWITCH_POLICY="$2"
            shift 2
            ;;
        --agent-kill-switch-attacks)
            if ! agent_kill_switch_mode_valid "${2:-}"; then
                error "--agent-kill-switch-attacks takes off, warn or enforce (got '${2:-}')."
            fi
            CONFIG_AGENT_KILL_SWITCH_ATTACKS="$2"
            shift 2
            ;;
        --export-ai-details)
            CONFIG_EXPORT_AI_DETAILS="$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
            if ! ai_details_valid "$CONFIG_EXPORT_AI_DETAILS"; then
                error "--export-ai-details takes none or a comma-separated list of agents, mcp, programs, folders, secrets, findings (got '${2:-}')."
            fi
            shift 2
            ;;
        --name-lookup)
            CONFIG_NAME_LOOKUP="$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]')"
            if ! name_lookup_valid "$CONFIG_NAME_LOOKUP"; then
                error "--name-lookup takes public, system or none (got '${2:-}')."
            fi
            shift 2
            ;;
        --usage-statistics)
            CONFIG_USAGE_STATISTICS="$(on_or_off "${2:-}")" || error "--usage-statistics takes on or off (got '${2:-}')."
            shift 2
            ;;
        --crash-reports)
            CONFIG_CRASH_REPORTS="$(on_or_off "${2:-}")" || error "--crash-reports takes on or off (got '${2:-}')."
            shift 2
            ;;
        --no-usage-statistics)
            CONFIG_USAGE_STATISTICS="off"
            shift
            ;;
        --no-crash-reports)
            CONFIG_CRASH_REPORTS="off"
            shift
            ;;
        --agentic-mode)
            CONFIG_AGENTIC_MODE="$2"
            CONFIG_AGENTIC_MODE_SET="true"
            shift 2
            ;;
        --agentic-provider)
            CONFIG_AGENTIC_PROVIDER="$2"
            CONFIG_AGENTIC_PROVIDER_SET="true"
            shift 2
            ;;
        --agentic-interval)
            CONFIG_AGENTIC_INTERVAL="$2"
            CONFIG_AGENTIC_INTERVAL_SET="true"
            shift 2
            ;;
        --llm-api-key)
            CONFIG_LLM_API_KEY="$2"
            shift 2
            ;;
        --llm-base-url)
            CONFIG_LLM_BASE_URL="$2"
            shift 2
            ;;
        --llm-model)
            CONFIG_LLM_MODEL="$2"
            shift 2
            ;;
        --llm-region)
            CONFIG_LLM_REGION="$2"
            shift 2
            ;;
        # Legacy options for backwards compatibility (prefer --agentic-provider + env vars).
        # They now carry their value into the conf like the new flags; discarding
        # it left the service with no credential and no warning.
        --claude-api-key|--openai-api-key)
            warn "Note: $1 is deprecated. Use --llm-api-key or the EDAMAME_LLM_API_KEY env var instead"
            CONFIG_LLM_API_KEY="$2"
            shift 2
            ;;
        --ollama-base-url)
            warn "Note: $1 is deprecated. Use --llm-base-url or the EDAMAME_LLM_BASE_URL env var instead"
            CONFIG_LLM_BASE_URL="$2"
            shift 2
            ;;
        --ollama-api-key)
            warn "Note: $1 is deprecated and ignored. Use --agentic-provider ollama with --llm-base-url instead"
            shift 2
            ;;
        --slack-bot-token)
            CONFIG_SLACK_BOT_TOKEN="$2"
            shift 2
            ;;
        --slack-actions-channel)
            CONFIG_SLACK_ACTIONS_CHANNEL="$2"
            shift 2
            ;;
        --slack-escalations-channel)
            CONFIG_SLACK_ESCALATIONS_CHANNEL="$2"
            shift 2
            ;;
        --install-dir)
            CONFIG_INSTALL_DIR="$2"
            shift 2
            ;;
        --state-file)
            CONFIG_STATE_FILE="$2"
            shift 2
            ;;
        --force-binary)
            CONFIG_FORCE_BINARY="true"
            shift
            ;;
        --debug-build)
            CONFIG_DEBUG_BUILD="true"
            CONFIG_FORCE_BINARY="true"
            shift
            ;;
        --version)
            CONFIG_VERSION="${2#v}"
            if ! requested_version_valid "$CONFIG_VERSION"; then
                error "--version takes a release version, X.Y.Z (got '${2:-}')."
            fi
            shift 2
            ;;
        --start-lanscan)
            CONFIG_START_LANSCAN="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        --start-capture)
            CONFIG_START_CAPTURE="true"
            CONFIG_NETWORK_SET="true"
            shift
            ;;
        *)
            warn "Unknown option: $1"
            shift
            ;;
    esac
done

PLATFORM=$(detect_platform)
ARCH=$(uname -m 2>/dev/null || echo "unknown")
LINUX_ARCH_NORMALIZED="$ARCH"
LINUX_LIBC_FLAVOR="gnu"
STATE_FILE="$CONFIG_STATE_FILE"
STATE_FILE_WRITTEN="false"
INSTALL_DIR="$CONFIG_INSTALL_DIR"
INSTALL_METHOD=""
INSTALLED_VIA_PACKAGE_MANAGER="false"
FINAL_BINARY_PATH=""
BINARY_PATH=""
SKIP_INSTALLATION="false"
SKIP_CONFIGURATION="false"

if [ -n "$STATE_FILE" ]; then
    info "Installer state will be written to $STATE_FILE"
fi
trap 'write_state_file' EXIT

case "$PLATFORM" in
    linux)
        if [ ! -f /etc/os-release ]; then
            error "/etc/os-release not found. Unable to detect Linux distribution."
        fi
        . /etc/os-release
        case "$ARCH" in
            armv7l|armhf)
                LINUX_ARCH_NORMALIZED="armv7"
                ;;
            *)
                LINUX_ARCH_NORMALIZED="$ARCH"
                ;;
        esac
        if [ "$ID" = "alpine" ]; then
            LINUX_LIBC_FLAVOR="musl"
        else
            GLIBC_VERSION=$(detect_glibc_version)
            case "$ARCH" in
                x86_64)
                    # We build the x86_64 deb binary on glibc 2.29 or older
                    if [ -n "$GLIBC_VERSION" ] && version_lt "$GLIBC_VERSION" "2.29"; then
                        LINUX_LIBC_FLAVOR="musl"
                        PLATFORM="linux-musl"
                    fi
                    ;;
                aarch64)
                    # We build the aarch64 deb binary on glibc 2.35 or older
                    if [ -n "$GLIBC_VERSION" ] && version_lt "$GLIBC_VERSION" "2.35"; then
                        LINUX_LIBC_FLAVOR="musl"
                        PLATFORM="linux-musl"
                    fi
                    ;;
                *)
                    ;;
            esac
            # The static program, built for these two, needs no library.
            if [ "$LINUX_LIBC_FLAVOR" != "musl" ] && ! glibc_program_can_start; then
                case "$ARCH" in
                    x86_64|aarch64)
                        LINUX_LIBC_FLAVOR="musl"
                        PLATFORM="linux-musl"
                        ;;
                esac
            fi
        fi
        ;;
    macos)
        ID="macos"
        ;;
    windows)
        ID="windows"
        ;;
    *)
        error "Unsupported platform detected."
        ;;
esac

if [ -z "$INSTALL_DIR" ]; then
    INSTALL_DIR="$(default_install_dir)"
fi

BINARY_ALREADY_PRESENT="false"
if command -v edamame_posture >/dev/null 2>&1; then
    BINARY_ALREADY_PRESENT="true"
else
    install_dir_check="$INSTALL_DIR"
    if [ -z "$install_dir_check" ]; then
        install_dir_check="$HOME"
    fi
    binary_candidate="$install_dir_check/edamame_posture"
    if [ "$PLATFORM" = "windows" ]; then
        binary_candidate="${binary_candidate}.exe"
    fi
    if [ -f "$binary_candidate" ]; then
        BINARY_ALREADY_PRESENT="true"
    fi
fi

# The names of every variable this shell exports, comma-separated, for
# `--preserve-env=list` (names only; a bash function export is not a name).
exported_env_names() {
    awk 'BEGIN {
        n = 0
        for (name in ENVIRON) {
            if (name ~ /^[A-Za-z_][A-Za-z0-9_]*$/) {
                printf "%s%s", (n ? "," : ""), name
                n++
            }
        }
    }'
}

# What the daemon reads from its environment when it starts: the CI/CD markers
# it detects, the credentials and settings this script exports before the
# start (EDAMAME_PIN, the LLM key, Slack), the tokens the pipeline cancellation
# reads. Named whether or not they are set yet: a name absent from the
# environment is not preserved, nothing more.
DAEMON_ENV_NAMES="CI,GITHUB_ACTIONS,GITHUB_RUN_ID,GITHUB_REPOSITORY,GITLAB_CI,CI_PIPELINE_ID,CI_PROJECT_ID,JENKINS_HOME,CIRCLECI,TRAVIS,TF_BUILD,BITBUCKET_BUILD_NUMBER,TEAMCITY_VERSION,DRONE,BUILDKITE,CODEBUILD_BUILD_ID,BUILDER_OUTPUT,EDAMAME_PIN,EDAMAME_LLM_API_KEY,EDAMAME_LLM_BASE_URL,EDAMAME_LLM_MODEL,EDAMAME_LLM_REGION,EDAMAME_AGENTIC_SLACK_BOT_TOKEN,EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL,EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL,EDAMAME_AGENTIC_WEBHOOK_ACTIONS_TOKEN,EDAMAME_TELEGRAM_BOT_TOKEN,EDAMAME_TELEGRAM_CHAT_ID,EDAMAME_TELEGRAM_ALLOWED_USER_IDS,EDAMAME_TELEGRAM_INTERACTIVE_ENABLED,EDAMAME_CANCEL_PIPELINE_SCRIPT,EDAMAME_EXPORT_TO_PORTAL,EDAMAME_USAGE_STATISTICS,EDAMAME_CRASH_REPORTS,GH_TOKEN,GH_TOKEN_FILE,GITLAB_TOKEN,EDAMAME_LOG_LEVEL,RUST_LOG,RUST_BACKTRACE"

# How sudo carries the environment to the daemon. `sudo -E` carried all of it
# on sudo 1.x. sudo-rs (Ubuntu 25.10+, GitHub's ubuntu-26.04 runners since
# 2026-11-03) answers "preserving the entire environment is not supported,
# '-E' is ignored" and starts the daemon without it: no EDAMAME_PIN, no LLM
# key, no CI/CD detection, and the warning on stderr lands in any JSON a caller
# captures with 2>&1. For sudo-rs the variables are named with
# `--preserve-env=list`: what this shell exports plus what the daemon reads.
#
# A classic sudo keeps `-E`, whatever its version: it writes the VALUE of
# every variable named with `--preserve-env=list` to its log (the line gains
# "ENV=NAME=value ..."), which put the whole exported environment, secrets
# included, in the auth log or the journal on each call. `-E` carries the
# same environment and logs no value. sudo-rs logs the user, the terminal, the
# directory, the target user and the command, and no environment (read in its
# source, 0.2.15).
sudo_env_flag() {
    _sudo_version_line=$(sudo --version 2>/dev/null | head -n 1)
    case "$_sudo_version_line" in
        *sudo-rs*)
            echo "--preserve-env=$(exported_env_names),$DAEMON_ENV_NAMES"
            ;;
        *)
            # printf, not echo: a shell whose echo takes options (bash, when
            # the script is piped to it) prints nothing for "-E".
            printf '%s\n' '-E'
            ;;
    esac
}

ensure_privileged_runner() {
    if [ "$PLATFORM" = "windows" ]; then
        SUDO=""
        return 0
    fi

    if [ "$(id -u)" -eq 0 ]; then
        SUDO=""
        return 0
    fi

    if command -v sudo >/dev/null 2>&1; then
        # The environment reaches the daemon through sudo (CI/CD detection,
        # the PIN and the LLM key exported before the start): `sudo_env_flag`.
        SUDO="sudo $(sudo_env_flag)"
        return 0
    fi

    if command -v doas >/dev/null 2>&1; then
        # Note: doas environment preservation depends on doas.conf (keepenv rule)
        # For CI/CD detection, the cancellation script embeds values directly
        SUDO="doas"
        return 0
    fi

    if command -v su >/dev/null 2>&1; then
        if command -v apk >/dev/null 2>&1; then
            info "sudo not found. Attempting to install via apk (requires root credentials)..."
            if su -c "apk add --no-cache sudo" >/dev/null 2>&1; then
                SUDO="sudo $(sudo_env_flag)"
                return 0
            else
                warn "Automatic sudo installation via apk failed."
            fi
        elif command -v apt-get >/dev/null 2>&1; then
            info "sudo not found. Attempting to install via apt-get (requires root credentials)..."
            if su -c "apt-get update -qq && apt-get -o DPkg::Lock::Timeout=300 install -y sudo" >/dev/null; then
                SUDO="sudo $(sudo_env_flag)"
                return 0
            else
                warn "Automatic sudo installation via apt-get failed."
            fi
        fi
    fi

    error "This script requires sudo/doas privileges. Please install sudo (e.g., 'apk add sudo') or run as root."
}

ensure_privileged_runner

# Before this script runs a posture command of its own.
case "$PLATFORM" in
    macos) export_report_opt_outs "/Library/Application Support/EDAMAME/EDAMAME-Posture/edamame_posture.conf" ;;
    windows) export_report_opt_outs "${PROGRAMDATA:-C:/ProgramData}/EDAMAME/Posture/edamame_posture.conf" ;;
    *) export_report_opt_outs /etc/edamame_posture.conf ;;
esac

# Fix broken package state at the very start, before any operations
# This prevents dpkg errors when other packages are installed (e.g., in workflows)
if [ "$PLATFORM" = "linux" ] && command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    fix_broken_package_state || true
fi

# A repository entry this installer wrote whose signing key is missing makes
# every `apt-get update` of the host fail, and leaves apk a repository it
# cannot check, whatever this run goes on to do (reuse the installed binary,
# install the binary, use the package manager). Restore the key before
# anything else uses the package manager. Nothing is removed, and a host that
# is already right is left untouched.
if [ "$PLATFORM" = "linux" ] || [ "$PLATFORM" = "linux-musl" ]; then
    repair_edamame_apt_repository || true
    repair_edamame_apk_repository || true
fi

info "EDAMAME Posture Installer"
info "========================="
info "Platform: $PLATFORM"
info "Architecture: $ARCH"
if [ "$PLATFORM" = "linux" ]; then
    info "Detected OS: $ID"
fi

# True when the Linux service conf must be (re)written for this run's agentic
# mode / provider / interval / LLM credential: they differ from the current
# conf, or a managed service is installed with no conf at all.
service_agentic_update_pending() {
    [ "$PLATFORM" = "linux" ] || return 1
    service_conf_requested || return 1
    if [ ! -f /etc/edamame_posture.conf ]; then
        linux_service_installed
        return $?
    fi
    resolve_service_conf /etc/edamame_posture.conf
    [ "$SVC_AGENTIC_CHANGED" = "true" ]
}

# Check if edamame_posture is already installed with matching credentials and version
check_existing_installation() {
    # Locate existing binary
    EXISTING_BINARY=$(command -v edamame_posture 2>/dev/null || true)
    
    # If not found in PATH, check common installation locations
    if [ -z "$EXISTING_BINARY" ]; then
        # Check platform-specific paths
        if [ "$PLATFORM" = "windows" ]; then
            # Windows: check home directory with .exe extension
            CANDIDATE_BINARY="$HOME/edamame_posture.exe"
            if [ -f "$CANDIDATE_BINARY" ]; then
                EXISTING_BINARY="$CANDIDATE_BINARY"
            fi
        else
            # Linux/macOS: check home directory and standard paths
            for CANDIDATE_BINARY in \
                "$HOME/edamame_posture" \
                "/usr/local/bin/edamame_posture" \
                "/usr/bin/edamame_posture"; do
                if [ -f "$CANDIDATE_BINARY" ]; then
                    EXISTING_BINARY="$CANDIDATE_BINARY"
                    break
                fi
            done
        fi
    fi
    
    if [ -z "$EXISTING_BINARY" ]; then
        return 1  # Not installed
    fi
    
    info "Found existing edamame_posture at: $EXISTING_BINARY"
    # The checksum the release publishes for it, for a copy no package manager
    # installed; empty until it is known.
    EXISTING_DIGEST=""
    
    # Check version/SHA first - if outdated, always reinstall
    VERSION_CHECK_PASSED="false"
    
    # Determine if this is a package installation or binary
    IS_PACKAGE_INSTALL="false"
    if [ "$PLATFORM" = "linux" ]; then
        if command -v dpkg >/dev/null 2>&1 && dpkg -l edamame-posture 2>/dev/null | grep -q "^ii"; then
            IS_PACKAGE_INSTALL="true"
            # Existing APT path skips install_linux_via_apt(), which is
            # otherwise the only place that sets this flag. Without it the
            # trailing "binary installation" decision kills a healthy
            # systemd unit and starts a second background daemon.
            INSTALLED_VIA_PACKAGE_MANAGER="true"
            info "Detected package installation (APT)"
        elif command -v apk >/dev/null 2>&1 && apk info -e edamame-posture 2>/dev/null; then
            IS_PACKAGE_INSTALL="true"
            INSTALLED_VIA_PACKAGE_MANAGER="true"
            info "Detected package installation (APK)"
        fi
        # The package's own program, not another copy that comes first on PATH.
        if [ "$IS_PACKAGE_INSTALL" = "true" ] && [ -x "$PACKAGED_BIN" ]; then
            EXISTING_BINARY="$PACKAGED_BIN"
        fi
    elif [ "$PLATFORM" = "macos" ] && command -v brew >/dev/null 2>&1; then
        if brew list --cask edamame-posture >/dev/null 2>&1; then
            IS_PACKAGE_INSTALL="true"
            MACOS_CASK_INSTALL="true"
            # Desktop casks have no managed service; leave
            # INSTALLED_VIA_PACKAGE_MANAGER false so the installer still
            # starts/restarts the background daemon after reconfigure.
            info "Detected package installation (Homebrew cask)"
        fi
    elif [ "$PLATFORM" = "windows" ] && command -v choco >/dev/null 2>&1; then
        if choco list --local-only --exact edamame-posture 2>/dev/null | grep -q "^edamame-posture "; then
            IS_PACKAGE_INSTALL="true"
            info "Detected package installation (Chocolatey)"
        fi
    fi

    # macOS without the cask: the PKG this installer puts in place, whose
    # receipt carries its version (there is no raw macOS binary whose checksum
    # the release publishes). Any other binary is not the PKG's -- a raw copy
    # from an older installer, which macOS kills at launch -- so the PKG is
    # installed over it. Like the cask, the PKG has no managed service.
    MACOS_PKG_VERSION=""
    if [ "$PLATFORM" = "macos" ] && [ "$IS_PACKAGE_INSTALL" != "true" ]; then
        if macos_binary_is_from_pkg "$EXISTING_BINARY"; then
            MACOS_PKG_VERSION=$(macos_installed_pkg_version)
        fi
        if [ -z "$MACOS_PKG_VERSION" ]; then
            info "The existing binary is not the one the PKG installs; installing the PKG"
            return 1
        fi
        IS_PACKAGE_INSTALL="true"
        info "Detected package installation (PKG $MACOS_PKG_VERSION)"
    fi
    
    if [ -n "$CONFIG_VERSION" ]; then
        # --version: the installed version against the one asked for, never
        # against the latest release (a package manager's upgrade check would
        # take a pinned host to a newer version, or keep another one).
        if [ "$PLATFORM" = "linux" ] || [ "$PLATFORM" = "linux-musl" ]; then
            if [ "$IS_PACKAGE_INSTALL" != "true" ] && prepare_binary_artifact "linux" "$LINUX_LIBC_FLAVOR"; then
                EXISTING_DIGEST="$ARTIFACT_DIGEST"
            fi
        fi
        if ! binary_fit_for_root "$EXISTING_BINARY" "$EXISTING_DIGEST"; then
            info "The existing binary is not the one release ${CONFIG_VERSION} publishes, and accounts other than root can change it: will install ${CONFIG_VERSION} (--version)"
            return 1
        fi
        EXISTING_VERSION=$(posture_binary_version "$EXISTING_BINARY")
        if [ "$EXISTING_VERSION" != "$CONFIG_VERSION" ]; then
            info "Installed version ${EXISTING_VERSION:-unknown} is not the requested ${CONFIG_VERSION} (--version), will install it"
            return 1
        fi
        info "Installed version is the requested ${CONFIG_VERSION} (--version)"
        VERSION_CHECK_PASSED="true"
    elif [ "$IS_PACKAGE_INSTALL" = "true" ]; then
        # For package installations, check if update is available
        info "Checking if package is up to date..."
        NEEDS_UPGRADE="false"
        
        if [ "$PLATFORM" = "linux" ]; then
            if command -v apt-get >/dev/null 2>&1; then
                # A package that came from APT gets its upgrades from the
                # repository. This check installs nothing, so it adds
                # nothing: under a source list of ours that is in use it
                # restores the keyring, as the start of every run does, and
                # a list that was removed or whose entry is commented out
                # is left as it is.
                repair_edamame_apt_repository
                # Check if apt upgrade would upgrade edamame-posture
                refresh_edamame_apt_source
                if apt list --upgradable 2>/dev/null | grep -q "edamame-posture"; then
                    info "Newer version available via APT"
                    NEEDS_UPGRADE="true"
                else
                    info "APT package is up to date"
                    VERSION_CHECK_PASSED="true"
                fi
            elif command -v apk >/dev/null 2>&1; then
                # For APK, check if upgrade would update the package
                if apk version edamame-posture 2>/dev/null | grep -q "<"; then
                    info "Newer version available via APK"
                    NEEDS_UPGRADE="true"
                else
                    info "APK package is up to date"
                    VERSION_CHECK_PASSED="true"
                fi
            fi
        elif [ "$PLATFORM" = "macos" ] && [ "$CONFIG_DEBUG_BUILD" = "true" ]; then
            # Nothing tells an installed debug PKG from the release one (same
            # receipt, same version): --debug-build always installs it.
            info "--debug-build: the debug PKG will be installed"
            NEEDS_UPGRADE="true"
        elif [ "$PLATFORM" = "macos" ] && [ "${MACOS_CASK_INSTALL:-false}" = "true" ]; then
            # Check if Homebrew cask has an update
            if brew outdated --cask edamame-posture 2>/dev/null | grep -q "edamame-posture"; then
                info "Newer version available via Homebrew cask"
                NEEDS_UPGRADE="true"
            else
                info "Homebrew cask is up to date"
                VERSION_CHECK_PASSED="true"
            fi
        elif [ "$PLATFORM" = "macos" ]; then
            # The PKG: its receipt against the latest release. Upgrade only to
            # a newer version whose PKG is published, never back to the older
            # releases install_macos_via_pkg falls back to while the latest one
            # is still uploading its macOS assets.
            if fetch_latest_release_tag && [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
                if ! version_lt "$MACOS_PKG_VERSION" "$LATEST_RELEASE_TAG_PRIMARY"; then
                    info "PKG is up to date ($MACOS_PKG_VERSION, latest release $LATEST_RELEASE_TAG_PRIMARY)"
                    VERSION_CHECK_PASSED="true"
                elif url_exists "${REPO_BASE_URL}/releases/download/v${LATEST_RELEASE_TAG_PRIMARY}/$(macos_pkg_name "$LATEST_RELEASE_TAG_PRIMARY")"; then
                    info "Newer PKG available ($MACOS_PKG_VERSION -> $LATEST_RELEASE_TAG_PRIMARY)"
                    NEEDS_UPGRADE="true"
                else
                    warn "Release v$LATEST_RELEASE_TAG_PRIMARY has no PKG yet; keeping the installed PKG $MACOS_PKG_VERSION"
                    VERSION_CHECK_PASSED="true"
                fi
            else
                warn "Cannot determine the latest release ($(latest_release_lookup_failure)); keeping the installed PKG $MACOS_PKG_VERSION"
                VERSION_CHECK_PASSED="true"
            fi
        elif [ "$PLATFORM" = "windows" ] && command -v choco >/dev/null 2>&1; then
            # Chocolatey upgrade check
            if choco outdated --limit-output 2>/dev/null | grep -q "^edamame-posture|"; then
                info "Newer version available via Chocolatey"
                NEEDS_UPGRADE="true"
            else
                info "Chocolatey package is up to date"
                VERSION_CHECK_PASSED="true"
            fi
        fi
        
        if [ "$NEEDS_UPGRADE" = "true" ]; then
            info "Package needs upgrade, will proceed with installation"
            return 1  # Need to upgrade
        fi
    else
        # For binary installations, check SHA against latest release
        info "Checking binary version via SHA comparison..."
        
        # Prepare artifact info to get expected SHA
        # Normalize platform for prepare_binary_artifact (linux-musl -> linux)
        local artifact_platform="$PLATFORM"
        if [ "$artifact_platform" = "linux-musl" ]; then
            artifact_platform="linux"
        fi
        # Reusing the installed binary needs no version: when the latest
        # release cannot be determined, keep it (the version check is skipped,
        # as when the release publishes no checksum) rather than stop.
        if ! prepare_binary_artifact "$artifact_platform" "$LINUX_LIBC_FLAVOR"; then
            warn "Cannot determine the latest release ($(latest_release_lookup_failure)); keeping the existing binary, version check skipped"
            VERSION_CHECK_PASSED="true"
        elif [ -n "$ARTIFACT_DIGEST" ]; then
            EXISTING_SHA=$(compute_sha256 "$EXISTING_BINARY" 2>/dev/null || true)
            
            if [ -n "$EXISTING_SHA" ]; then
                if [ "$EXISTING_SHA" = "$ARTIFACT_DIGEST" ]; then
                    DIGEST_SHORT=$(echo "$ARTIFACT_DIGEST" | cut -c1-16)
                    info "Binary SHA matches latest release (${DIGEST_SHORT}...)"
                    EXISTING_DIGEST="$ARTIFACT_DIGEST"
                    VERSION_CHECK_PASSED="true"
                else
                    EXISTING_SHORT=$(echo "$EXISTING_SHA" | cut -c1-16)
                    DIGEST_SHORT=$(echo "$ARTIFACT_DIGEST" | cut -c1-16)
                    info "Binary SHA differs from latest release"
                    info "  Existing: ${EXISTING_SHORT}..."
                    info "  Latest:   ${DIGEST_SHORT}..."
                    info "Will proceed with binary update"
                    return 1  # Need to update
                fi
            else
                warn "Cannot compute SHA of existing binary, will proceed with installation"
                return 1  # Cannot verify, reinstall
            fi
        else
            warn "Cannot read the checksum of the latest release's binary (${ASSET_DIGEST_DETAIL:-no detail}), will skip version check"
            # Reusing the installed binary downloads nothing: fail open for
            # the version check only (a download is always verified).
            VERSION_CHECK_PASSED="true"
        fi
    fi
    
    # Version check must pass before we consider credentials
    if [ "$VERSION_CHECK_PASSED" != "true" ]; then
        info "Version/SHA check failed, will proceed with installation"
        return 1
    fi
    
    # The lines below start this program with root's rights. When its checksum
    # could not be compared, it stays only where root alone could put it.
    if ! binary_fit_for_root "$EXISTING_BINARY" "$EXISTING_DIGEST"; then
        warn "The existing binary could not be checked, and accounts other than root can change it: will install it again"
        return 1
    fi

    # Version is OK, now check credentials
    if ! credentials_provided; then
        info "No credentials provided, version is up to date, reusing existing installation"
        BINARY_PATH="$EXISTING_BINARY"
        FINAL_BINARY_PATH="$EXISTING_BINARY"
        INSTALL_METHOD="existing"
        SKIP_INSTALLATION="true"
        if [ "$PLATFORM" = "linux" ] && [ "$IS_PACKAGE_INSTALL" = "true" ]; then
            INSTALLED_VIA_PACKAGE_MANAGER="true"
        fi
        # A reconfigure without Hub credentials (disconnected host, or an
        # operator adding --agentic-mode / EDAMAME_LLM_API_KEY to an existing
        # install) used to stop here, so the agentic mode and the key never
        # reached the service conf and the daemon adjudicated nothing.
        if service_agentic_update_pending; then
            info "Agentic mode / LLM settings differ from the service configuration, will reconfigure"
            SKIP_CONFIGURATION="false"
            return 1  # Skip installation but reconfigure
        fi
        # macOS/Windows have no service conf: the daemon takes the agentic
        # settings on its command line at start. Start one if none runs.
        if [ "$PLATFORM" != "linux" ] && agentic_requested; then
            if is_posture_process_running; then
                warn "A daemon is already running; agentic settings on $PLATFORM apply only when it starts."
                warn "Stop it ('edamame_posture stop') and re-run the installer to apply them."
            else
                info "Agentic mode requested and no daemon is running, will start one"
                SKIP_CONFIGURATION="false"
                SHOULD_START_DAEMON="true"
                return 1
            fi
        fi
        SKIP_CONFIGURATION="true"
        return 0  # Skip everything
    fi
    
    # Credentials provided - check if service is running with matching credentials
    info "Checking if existing installation matches provided credentials..."
    
    # Try to get status (capture both stdout and stderr)
    STATUS_EXIT_CODE=0
    if [ -n "$SUDO" ]; then
        STATUS_OUTPUT=$($SUDO "$EXISTING_BINARY" status 2>&1) || STATUS_EXIT_CODE=$?
    else
        STATUS_OUTPUT=$("$EXISTING_BINARY" status 2>&1) || STATUS_EXIT_CODE=$?
    fi
    
    # Check if status command succeeded
    if [ $STATUS_EXIT_CODE -ne 0 ] || [ -z "$STATUS_OUTPUT" ]; then
        warn "Cannot get status from existing installation (exit code: $STATUS_EXIT_CODE)"
        if [ -n "$STATUS_OUTPUT" ]; then
            warn "Status output:"
            echo "$STATUS_OUTPUT" | while IFS= read -r line; do
                warn "  $line"
            done
        else
            warn "Status command produced no output"
        fi
        
        # Status failed - daemon may be in bad state (version mismatch, corrupted, etc.)
        # We need to kill any existing daemon and restart fresh
        warn "Daemon status check failed - will kill existing daemon and restart fresh"
        
        # First try graceful stop
        info "Attempting graceful daemon stop..."
        set +e
        if [ -n "$SUDO" ]; then
            $SUDO "$EXISTING_BINARY" stop >/dev/null 2>&1
        else
            "$EXISTING_BINARY" stop >/dev/null 2>&1
        fi
        STOP_EXIT=$?
        set -e
        
        if [ $STOP_EXIT -eq 0 ]; then
            info "Graceful stop succeeded"
        else
            warn "Graceful stop failed (exit code: $STOP_EXIT) - will force kill"
        fi
        
        # Wait for process to exit
        if wait_for_process_exit 10; then
            info "Daemon stopped successfully"
        else
            warn "Daemon still running after graceful stop attempt - force killing"
            if [ "$PLATFORM" = "windows" ]; then
                taskkill //F //IM edamame_posture.exe >/dev/null 2>&1 || true
            else
                if [ -n "$SUDO" ]; then
                    $SUDO pkill -9 -x edamame_posture 2>/dev/null || true
                else
                    pkill -9 -x edamame_posture 2>/dev/null || true
                fi
            fi
            
            # Wait again after force kill
            if wait_for_process_exit 5; then
                info "Daemon killed successfully"
            else
                warn "Failed to kill daemon - processes may still be running"
            fi
        fi
        
        # Set up for fresh start
        BINARY_PATH="$EXISTING_BINARY"
        FINAL_BINARY_PATH="$EXISTING_BINARY"
        INSTALL_METHOD="existing"
        SKIP_INSTALLATION="true"
        
        # Since we killed the daemon, we need to start it fresh
        # Don't skip configuration - we need the daemon to be started
        SKIP_CONFIGURATION="false"
        SHOULD_START_DAEMON="true"
        
        info "Will use existing binary and start daemon fresh"
        
        return 1  # Skip installation, but ensure daemon restart
    fi
    
    # Parse credentials from status
    RUNNING_USER=$(echo "$STATUS_OUTPUT" | grep "Connected user:" | sed 's/.*Connected user: //' | tr -d ' ')
    RUNNING_DOMAIN=$(echo "$STATUS_OUTPUT" | grep "Connected domain:" | sed 's/.*Connected domain: //' | tr -d ' ')
    RUNNING_DEVICE_ID=$(echo "$STATUS_OUTPUT" | grep "Device ID:" | sed 's/.*Device ID: //' | tr -d ' ')
    IS_CONNECTED=$(echo "$STATUS_OUTPUT" | grep "Is connected:" | sed 's/.*Is connected: //' | tr -d ' ')
    
    credentials_match_for_reuse \
        "$IS_CONNECTED" "$RUNNING_USER" "$RUNNING_DOMAIN" "$RUNNING_DEVICE_ID" \
        "$CONFIG_USER" "$CONFIG_DOMAIN" "$CONFIG_DEVICE_ID"
    
    if [ "$CREDENTIALS_MATCH" = "true" ]; then
        info "Existing installation is running with matching credentials (user: $CONFIG_USER, domain: $CONFIG_DOMAIN)"
        if [ -n "$RUNNING_DEVICE_ID" ]; then
            info "  Device ID (running): $RUNNING_DEVICE_ID"
        elif [ -n "$CONFIG_DEVICE_ID" ]; then
            info "  Device ID (requested): $CONFIG_DEVICE_ID"
        fi
        
        # Check if we need to update service configuration with new parameters
        # (e.g., network flags were added after initial install)
        NEED_CONFIG_UPDATE="false"
        if [ "$PLATFORM" = "linux" ] && [ -f "/etc/edamame_posture.conf" ]; then
            # Check if network flags are provided but missing from config
            if [ "$CONFIG_START_LANSCAN" = "true" ] || [ "$CONFIG_START_CAPTURE" = "true" ]; then
                CURRENT_LANSCAN=$(conf_yaml_value /etc/edamame_posture.conf start_lanscan)
                CURRENT_CAPTURE=$(conf_yaml_value /etc/edamame_posture.conf start_capture)
                [ -n "$CURRENT_LANSCAN" ] || CURRENT_LANSCAN="false"
                [ -n "$CURRENT_CAPTURE" ] || CURRENT_CAPTURE="false"
                
                if [ "$CONFIG_START_LANSCAN" = "true" ] && [ "$CURRENT_LANSCAN" != "true" ]; then
                    info "Network scan flag not in config, will update"
                    NEED_CONFIG_UPDATE="true"
                fi
                if [ "$CONFIG_START_CAPTURE" = "true" ] && [ "$CURRENT_CAPTURE" != "true" ]; then
                    info "Packet capture flag not in config, will update"
                    NEED_CONFIG_UPDATE="true"
                fi
            fi
        fi
        # Agentic mode, provider, interval or LLM credential changed: the
        # conf must be rewritten and (see configure_service) the daemon
        # restarted, or it keeps running without an adjudicator.
        if service_agentic_update_pending; then
            info "Agentic mode / LLM settings differ from the service configuration, will update"
            NEED_CONFIG_UPDATE="true"
        fi
        
        info "Skipping installation"
        BINARY_PATH="$EXISTING_BINARY"
        FINAL_BINARY_PATH="$EXISTING_BINARY"
        INSTALL_METHOD="existing"
        SKIP_INSTALLATION="true"
        # Existing APT/APK installs never enter install_linux_via_*, so
        # re-assert the package-manager flag here for the daemon decision.
        # Desktop casks/choco must keep this false so the background daemon
        # still starts after a reconfigure-only pass.
        if [ "$PLATFORM" = "linux" ] && [ "$IS_PACKAGE_INSTALL" = "true" ]; then
            INSTALLED_VIA_PACKAGE_MANAGER="true"
        fi
        
        if [ "$NEED_CONFIG_UPDATE" = "true" ]; then
            info "Configuration update needed for new parameters"
            SKIP_CONFIGURATION="false"
        else
            info "Configuration is up to date, skipping"
            SKIP_CONFIGURATION="true"
            return 0  # Skip everything
        fi
        
        return 1  # Skip installation but allow configuration update
    fi
    
    if [ "$IS_CONNECTED" = "true" ]; then
        info "Existing installation has different credentials (user: $RUNNING_USER, domain: $RUNNING_DOMAIN)"
        if [ "$PLATFORM" = "linux" ]; then
            info "Will skip installation but reconfigure with new credentials"
        else
            info "Will restart daemon on $PLATFORM with new credentials"
        fi
    else
        info "Existing installation is not connected"
        if [ "$PLATFORM" = "linux" ]; then
            info "Will skip installation but reconfigure"
        else
            info "Will start daemon on $PLATFORM with provided credentials"
        fi
    fi
    
    # Binary exists, skip installation
    BINARY_PATH="$EXISTING_BINARY"
    FINAL_BINARY_PATH="$EXISTING_BINARY"
    INSTALL_METHOD="existing"
    SKIP_INSTALLATION="true"
    if [ "$PLATFORM" = "linux" ] && [ "$IS_PACKAGE_INSTALL" = "true" ]; then
        INSTALLED_VIA_PACKAGE_MANAGER="true"
    fi
    # Only reconfigure on Linux (only platform with system service)
    if [ "$PLATFORM" = "linux" ]; then
        SKIP_CONFIGURATION="false"
    else
        SKIP_CONFIGURATION="true"
    fi
    
    # On non-Linux platforms (Windows/macOS), there's no service configuration,
    # so we must start/restart the daemon manually when credentials are provided
    # and either: daemon is not connected OR credentials don't match
    if credentials_provided && [ "$PLATFORM" != "linux" ]; then
        info "Will start/restart daemon on $PLATFORM with provided credentials"
        SHOULD_START_DAEMON="true"
    fi
    
    return 1  # Skip installation, conditionally reconfigure
}

# Early check: determine if we can skip installation and/or configuration
check_existing_installation || true  # Sets SKIP_INSTALLATION and SKIP_CONFIGURATION flags

if [ "$PLATFORM" = "linux" ] && [ "$SKIP_INSTALLATION" = "true" ]; then
    ensure_linux_packet_capture_support || error "Failed to repair required Linux runtime dependencies for existing edamame_posture installation"
fi

if [ "$SKIP_INSTALLATION" = "true" ] && [ "$SKIP_CONFIGURATION" = "true" ]; then
    info "✓ Installation check complete - existing installation is perfect, nothing to do"
elif [ "$SKIP_INSTALLATION" = "true" ] && [ "$SKIP_CONFIGURATION" = "false" ]; then
    info "✓ Installation check complete - will use existing binary but reconfigure service"
fi

if [ "$SKIP_INSTALLATION" = "false" ]; then
    if [ "$PLATFORM" = "linux" ]; then
        linux_pkg_installed="false"

        if [ "$CONFIG_FORCE_BINARY" != "true" ]; then
            case "$ID" in
                "alpine")
                    if install_linux_via_apk; then
                        linux_pkg_installed="true"
                        INSTALL_METHOD="apk"
                        INSTALLED_VIA_PACKAGE_MANAGER="true"
                    fi
                    ;;
                "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
                    if install_linux_via_apt; then
                        linux_pkg_installed="true"
                        INSTALL_METHOD="apt"
                        INSTALLED_VIA_PACKAGE_MANAGER="true"
                    fi
                    ;;
                *)
                    warn "Unsupported distribution for package installation: $ID"
                    ;;
            esac
        fi

        if [ "$linux_pkg_installed" != "true" ]; then
            warn "Using direct binary installation for Linux..."
            install_binary_release "linux" "$LINUX_LIBC_FLAVOR"
            ensure_linux_packet_capture_support || error "Failed to install required Linux runtime dependencies for edamame_posture binary"
        fi
    elif [ "$PLATFORM" = "linux-musl" ]; then
        warn "No package can be installed on this Linux ($ID, glibc ${GLIBC_VERSION:-unknown}): using the static program, without a service."
        install_binary_release "linux" "musl"
    elif [ "$PLATFORM" = "macos" ]; then
        # The PKG only (see install_macos_via_pkg): --force-binary skips
        # Homebrew, --debug-build takes the debug PKG, and nothing falls back
        # to a raw binary.
        if [ "$CONFIG_DEBUG_BUILD" = "true" ]; then
            info "--debug-build on macOS installs the debug PKG (macOS has no usable raw binary)"
            install_macos_via_pkg debug || macos_install_failed "the debug PKG (--debug-build)"
        elif [ "$CONFIG_FORCE_BINARY" = "true" ]; then
            info "--force-binary on macOS installs the PKG (macOS has no usable raw binary)"
            install_macos_via_pkg || macos_install_failed "the PKG (--force-binary)"
        elif [ -n "$CONFIG_VERSION" ]; then
            # The Homebrew cask serves its own version, not the one asked for.
            install_macos_via_pkg || macos_install_failed "the PKG of ${CONFIG_VERSION} (--version)"
        elif install_macos_via_pkg; then
            :
        elif install_macos_via_brew; then
            :
        else
            macos_install_failed "the PKG or the Homebrew cask"
        fi
    elif [ "$PLATFORM" = "windows" ]; then
        # Prefer direct binary on Windows: the Chocolatey community feed lags
        # behind GitHub releases due to its moderation/review process, so
        # direct binary download gives users the latest version immediately.
        info "Installing via direct binary download for Windows..."
        # Chocolatey does not need the release this installer resolves, so a
        # failed lookup or download falls back to it instead of stopping;
        # except with --version: Chocolatey serves its own version.
        if [ -n "$CONFIG_VERSION" ]; then
            install_binary_release "windows" ""
        elif ! install_binary_release "windows" "" fallback; then
            warn "Direct binary download failed, falling back to Chocolatey..."
            if ! install_windows_via_choco; then
                error "All Windows installation methods failed. Direct download: ${BINARY_INSTALL_ERROR:-failed} Chocolatey: not installed, or its install failed."
            fi
        fi
    else
        info "Installing via direct binary download for $PLATFORM..."
        install_binary_release "$PLATFORM" ""
    fi
fi

# Configure service if configuration parameters were provided
configure_service() {
    CONF_FILE="/etc/edamame_posture.conf"

    # The managed service reads its whole configuration, the LLM credential
    # included, from $CONF_FILE. Returning here when the file is missing left
    # an installed unit with no conf (its wrapper then exits at every start)
    # and dropped the agentic mode on the floor; create it instead. Without a
    # managed service (direct binary install) there is nothing to configure:
    # the installer starts the daemon itself with the settings on its command
    # line and the key in its environment.
    if [ ! -f "$CONF_FILE" ] && ! linux_service_installed; then
        info "No service configuration file found at $CONF_FILE and no managed service installed"
        info "Service configuration only available for APT/APK installations"
        return 0
    fi

    # Check if any configuration was provided. Anything a run leaves out is
    # carried over from the current conf (resolve_service_conf), so a run
    # without options has nothing to change.
    if [ -f "$CONF_FILE" ] && ! service_conf_requested; then
        info "No configuration parameters provided, skipping service configuration"
        return 0
    fi
    if [ ! -f "$CONF_FILE" ]; then
        warn "Service installed but $CONF_FILE is missing; creating it"
    fi
    
    info "Configuring EDAMAME Posture service..."

    # Take the lock before reading the pre-existing conf so that a concurrent
    # worker cannot rewrite it between the snapshot and the restart decision.
    acquire_install_lock
    if [ "$INSTALL_LOCK_HELD" = "true" ]; then
        info "Holding $EDAMAME_INSTALL_LOCK for the configure/restart section"
    fi

    # Snapshot the conf as it was BEFORE this run rewrites it. The restart
    # decision below needs to know whether the credentials predate the
    # running daemon; comparing the post-write conf against the requested
    # config is a tautology and always answers "reuse".
    PRE_CONF_USER=$(conf_yaml_value "$CONF_FILE" edamame_user)
    PRE_CONF_DOMAIN=$(conf_yaml_value "$CONF_FILE" edamame_domain)
    PRE_CONF_MTIME=$(file_mtime_epoch "$CONF_FILE")

    # Preserve the already-running Hub device identity on shared hosts.
    # Concurrent CI jobs each pass a distinct --device-id (github.run_id
    # + timestamp). Writing that into /etc/edamame_posture.conf while
    # leaving the systemd unit up means the next Restart=always (or a
    # post-job SIGTERM) brings the daemon back under the last job's
    # device-id and thrash-restarts siblings. When the service is
    # already active with matching user/domain, keep the on-disk
    # device-id. A real credential change (different user/domain)
    # still takes the requested device-id.
    PRESERVE_DEVICE_ID=""
    if [ -f "$CONF_FILE" ]; then
        case "$ID" in
            "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin"|"alpine")
                _service_active="false"
                if [ "$ID" = "alpine" ]; then
                    if command -v rc-service >/dev/null 2>&1 && \
                       rc-service edamame_posture status >/dev/null 2>&1; then
                        _service_active="true"
                    fi
                elif command -v systemctl >/dev/null 2>&1 && systemd_available; then
                    if systemctl is-active --quiet edamame_posture.service 2>/dev/null; then
                        _service_active="true"
                    fi
                fi
                if [ "$_service_active" = "true" ]; then
                    _conf_user=$(conf_yaml_value "$CONF_FILE" edamame_user)
                    _conf_domain=$(conf_yaml_value "$CONF_FILE" edamame_domain)
                    if [ -n "$CONFIG_USER" ] && [ -n "$CONFIG_DOMAIN" ] && \
                       [ "$_conf_user" = "$CONFIG_USER" ] && \
                       [ "$_conf_domain" = "$CONFIG_DOMAIN" ]; then
                        PRESERVE_DEVICE_ID=$(conf_yaml_value "$CONF_FILE" edamame_device_id)
                    fi
                fi
                ;;
        esac
    fi
    EFFECTIVE_DEVICE_ID="$CONFIG_DEVICE_ID"
    if [ -n "$PRESERVE_DEVICE_ID" ]; then
        info "Preserving running service device-id ($PRESERVE_DEVICE_ID); ignoring requested ($CONFIG_DEVICE_ID)"
        EFFECTIVE_DEVICE_ID="$PRESERVE_DEVICE_ID"
    fi
    
    # Merge this run's options over the current conf: every group the run
    # leaves out (agentic mode, provider, interval, each credential slot,
    # notification keys, and connection / network settings when not given)
    # keeps its current value, so a re-run never silently erases what makes
    # the daemon adjudicate.
    resolve_service_conf "$CONF_FILE"
    if [ -n "$CONFIG_USER" ] || [ -n "$CONFIG_DOMAIN" ] || [ -n "$CONFIG_PIN" ]; then
        SVC_DEVICE_ID="$EFFECTIVE_DEVICE_ID"
    fi
    SERVICE_AGENTIC_CHANGED="$SVC_AGENTIC_CHANGED"
    if [ -n "$SVC_LLM_OVERRIDES_CLEARED" ]; then
        info "Provider '${SVC_PREVIOUS_PROVIDER:-none}' -> '$SVC_AGENTIC_PROVIDER': cleared $SVC_LLM_OVERRIDES_CLEARED,"
        info "set for the previous provider (pass --llm-model / --llm-base-url to set them for '$SVC_AGENTIC_PROVIDER')."
    fi
    if service_conf_agentic_without_credential; then
        warn "Agentic mode '$SVC_AGENTIC_MODE' was requested but no LLM credential was supplied."
        warn "Export EDAMAME_LLM_API_KEY or pass --llm-api-key so the service can adjudicate"
        warn "(with --agentic-provider bedrock, --llm-region and --llm-model too);"
        warn "without one the daemon starts with the AI assistant disabled."
    fi

    # Render into a private temp file (mktemp creates it 0600): it carries
    # the key, which must never be world-readable nor printed.
    TMP_CONF=$(mktemp)
    render_service_conf > "$TMP_CONF"

    write_service_conf "$TMP_CONF" "$CONF_FILE"
    if [ "$CONF_CHANGED" = "true" ]; then
        info "✓ Service configuration updated at $CONF_FILE"
    else
        info "✓ Service configuration already matches request at $CONF_FILE (left untouched)"
    fi
    # Never print the credential itself, only whether one is present.
    _svc_cred_state="none"
    service_conf_has_credential && _svc_cred_state="present"
    info "  Agentic mode: $SVC_AGENTIC_MODE, provider: ${SVC_AGENTIC_PROVIDER:-auto}, LLM credential: $_svc_cred_state"
    rm -f "$TMP_CONF"
    
    # Check if service is already running with proper credentials.
    # NEED_CONFIG_UPDATE alone must NOT force a restart when user/domain
    # match -- shared hosts write conf and keep the unit up.
    SHOULD_RESTART="true"
    if credentials_provided; then
        info "Checking if service is already running with proper credentials..."
        
        # Check if service is active
        SERVICE_ACTIVE="false"
        case "$ID" in
            "alpine")
                if command -v rc-service >/dev/null 2>&1; then
                    if rc-service edamame_posture status 2>/dev/null | grep -q "started"; then
                        SERVICE_ACTIVE="true"
                    fi
                fi
                ;;
            "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
                if command -v systemctl >/dev/null 2>&1 && systemd_available; then
                    if systemctl is-active --quiet edamame_posture.service 2>/dev/null; then
                        SERVICE_ACTIVE="true"
                    fi
                fi
                ;;
        esac
        
        # If service is active, verify credentials match
        if [ "$SERVICE_ACTIVE" = "true" ]; then
            info "Service is active, verifying credentials..."
            # Wait a moment for service to fully initialize
            sleep 2
            
            # Get status output and parse credentials (capture both stdout and stderr)
            # A service that is still starting answers with an error: read it
            # here, or set -e ends the installation.
            local status_exit_code=0
            STATUS_OUTPUT=$($SUDO "$RESOLVED_BINARY_PATH" status 2>&1) || status_exit_code=$?
            
            if [ $status_exit_code -eq 0 ] && [ -n "$STATUS_OUTPUT" ]; then
                # Extract user, domain, and device ID from status output
                RUNNING_USER=$(echo "$STATUS_OUTPUT" | grep "Connected user:" | sed 's/.*Connected user: //' | tr -d ' ')
                RUNNING_DOMAIN=$(echo "$STATUS_OUTPUT" | grep "Connected domain:" | sed 's/.*Connected domain: //' | tr -d ' ')
                RUNNING_DEVICE_ID=$(echo "$STATUS_OUTPUT" | grep "Device ID:" | sed 's/.*Device ID: //' | tr -d ' ')
                IS_CONNECTED=$(echo "$STATUS_OUTPUT" | grep "Is connected:" | sed 's/.*Is connected: //' | tr -d ' ')
                RUNNING_BACKEND_ERROR=$(echo "$STATUS_OUTPUT" | grep "Backend error code:" | sed 's/.*Backend error code: //' | tr -d ' ')
                
                credentials_match_for_reuse \
                    "$IS_CONNECTED" "$RUNNING_USER" "$RUNNING_DOMAIN" "$RUNNING_DEVICE_ID" \
                    "$CONFIG_USER" "$CONFIG_DOMAIN" "$CONFIG_DEVICE_ID"
                
                if [ "$CREDENTIALS_MATCH" = "true" ] && \
                   [ "$IS_CONNECTED" != "true" ] && \
                   reuse_window_exhausted; then
                    # Right user/domain, but unconnected for longer than any
                    # legitimate connect takes: stuck, not slow. Reusing it
                    # would fail this job exactly the way it failed the last
                    # one, so trade a sibling's mid-connect for a daemon that
                    # can actually reach the Hub.
                    warn "Daemon has been up ${REUSE_UPTIME}s with matching credentials and is still not connected; restarting it"
                    if [ -n "$RUNNING_BACKEND_ERROR" ] && [ "$RUNNING_BACKEND_ERROR" != "None" ]; then
                        warn "  Last Hub error: $RUNNING_BACKEND_ERROR"
                    fi
                    warn "  (threshold $(midconnect_max_wait)s, override with EDAMAME_MIDCONNECT_MAX_WAIT)"
                elif [ "$CREDENTIALS_MATCH" = "true" ]; then
                    # Conf was rewritten (e.g. lanscan/capture flags) but
                    # user/domain still match. On shared hosts a restart
                    # thrash-kills sibling workers waiting on Hub connect;
                    # keep the unit up and let wait-for-connection finish.
                    # Network flags take effect on the next natural restart.
                    if [ "${NEED_CONFIG_UPDATE:-false}" = "true" ]; then
                        warn "Service matching credentials; conf updated on disk but skipping restart (shared-host reuse)"
                        warn "Network flag changes apply on next natural daemon restart"
                    fi
                    info "Service is running with matching credentials (user: $CONFIG_USER, domain: $CONFIG_DOMAIN), skipping restart"
                    if [ -n "$RUNNING_DEVICE_ID" ]; then
                        info "  Device ID (running): $RUNNING_DEVICE_ID"
                    elif [ -n "$CONFIG_DEVICE_ID" ]; then
                        info "  Device ID (requested): $CONFIG_DEVICE_ID"
                    fi
                    if [ "$IS_CONNECTED" != "true" ]; then
                        info "  Hub connect still in progress; wait-for-connection will poll"
                        if [ -n "$RUNNING_BACKEND_ERROR" ] && [ "$RUNNING_BACKEND_ERROR" != "None" ]; then
                            info "  Last Hub error: $RUNNING_BACKEND_ERROR (retried by wait-for-connection)"
                        fi
                    fi
                    SHOULD_RESTART="false"
                elif [ "$IS_CONNECTED" = "true" ]; then
                    info "Service is running with different credentials (user: $RUNNING_USER, domain: $RUNNING_DOMAIN), will restart"
                else
                    # Status reports no live credentials. Reuse the daemon
                    # only when provenance proves it could have read the
                    # requested ones; otherwise it is a pre-credential daemon
                    # that will never connect without a restart.
                    daemon_has_requested_credentials
                    if [ "$DAEMON_HAS_CREDENTIALS" = "true" ]; then
                        _midconnect_max=$(midconnect_max_wait)
                        if [ -n "$DAEMON_UPTIME_WITH_CREDENTIALS" ] && \
                           [ "$DAEMON_UPTIME_WITH_CREDENTIALS" -gt "$_midconnect_max" ]; then
                            warn "Daemon has run ${DAEMON_UPTIME_WITH_CREDENTIALS}s with these credentials without connecting; restarting it"
                            warn "  (threshold ${_midconnect_max}s, override with EDAMAME_MIDCONNECT_MAX_WAIT)"
                        else
                            info "Service active mid-connect with the requested credentials, skipping restart"
                            info "  Evidence: $DAEMON_CREDENTIALS_REASON"
                            SHOULD_RESTART="false"
                        fi
                    else
                        info "Service is active but cannot hold the requested credentials, will restart"
                        info "  Reason: $DAEMON_CREDENTIALS_REASON"
                    fi
                fi
            else
                warn "Unable to get service status (exit code: $status_exit_code), will restart"
                if [ -n "$STATUS_OUTPUT" ]; then
                    warn "Status command output:"
                    echo "$STATUS_OUTPUT" | while IFS= read -r line; do
                        warn "  $line"
                    done
                fi
            fi
        else
            info "Service is not active, will start it"
        fi
    fi
    
    # The daemon reads agentic mode, provider and key only at start. Reusing
    # a running daemon after they changed in the conf leaves it running with
    # the old ones -- typically "disabled", nothing adjudicated -- until some
    # unrelated restart. Siblings on a shared host that pass the same settings
    # find the conf unchanged and still reuse the daemon.
    if [ "$SHOULD_RESTART" != "true" ] && [ "${SERVICE_AGENTIC_CHANGED:-false}" = "true" ] && \
       [ "${CONF_CHANGED:-false}" = "true" ]; then
        info "Agentic mode / LLM settings changed in $CONF_FILE, restarting the service to apply them"
        SHOULD_RESTART="true"
    fi

    # Start or restart service only if needed
    if [ "$SHOULD_RESTART" = "true" ]; then
        info "Starting/restarting EDAMAME Posture service..."
        
        case "$ID" in
                "alpine")
                    service_started="false"
                    if command -v rc-service >/dev/null 2>&1; then
                        # Check if OpenRC is actually functional (e.g. /run/openrc/softlevel exists)
                        if [ -d "/run/openrc" ] && [ -f "/run/openrc/softlevel" ]; then
                            if command -v rc-update >/dev/null 2>&1; then
                                if rc-update show default 2>/dev/null | grep -q "edamame_posture"; then
                                    info "EDAMAME Posture already enabled in OpenRC default runlevel"
                                else
                                    info "Enabling EDAMAME Posture in OpenRC default runlevel..."
                                    $SUDO rc-update add edamame_posture default 2>/dev/null || \
                                        warn "Failed to add service to OpenRC default runlevel"
                                fi
                            fi
                            
                            if $SUDO rc-service edamame_posture restart >/dev/null 2>&1 || \
                               $SUDO rc-service edamame_posture start >/dev/null 2>&1; then
                                service_started="true"
                                # Wait for daemon to be ready after service start
                                if ! wait_for_daemon_ready "edamame_posture" 30; then
                                    warn "Service started but daemon not ready - may need more time to initialize"
                                fi
                                # The service owns the daemon from here; see the
                                # systemd branch below.
                                SHOULD_START_DAEMON="false"
                            else
                                warn "Failed to start service via rc-service"
                            fi
                        else
                            warn "OpenRC not initialized (container environment?), skipping service management"
                        fi
                    fi
                    
                    # If service failed to start (e.g. no OpenRC or init failed), try manual fallback
                    if [ "$service_started" != "true" ]; then
                        # First check if daemon is already running despite service failure
                        # This can happen if APK postinst started it before OpenRC was fully initialized
                        if $SUDO edamame_posture status >/dev/null 2>&1; then
                            info "Daemon is already running (likely started by APK postinst)"
                            show_daemon_status "edamame_posture"
                            # Stop it first so we can restart with proper credentials
                            info "Stopping existing daemon to reconfigure with provided credentials..."
                            $SUDO edamame_posture stop >/dev/null 2>&1 || true
                            sleep 2
                        fi
                        
                        warn "Falling back to manual background daemon start..."
                        
                        # Source the config manually to get variables
                        if [ -f "$CONF_FILE" ]; then
                            # We already have CONFIG_* variables in scope from the installer logic
                            # So we can just reuse the manual start logic that follows later in the script
                            # by setting SHOULD_START_DAEMON="true" and skipping the service check
                            SHOULD_START_DAEMON="true"
                            
                            info "Will launch daemon manually using provided credentials"
                        fi
                    fi
                    ;;
                "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
                    if command -v systemctl >/dev/null 2>&1 && systemd_available; then
                        $SUDO systemctl daemon-reload 2>/dev/null || true
                        $SUDO systemctl enable edamame_posture.service 2>/dev/null || true
                        if $SUDO systemctl restart edamame_posture.service 2>/dev/null; then
                            # Wait for daemon to be ready after service start
                            if ! wait_for_daemon_ready "edamame_posture" 30; then
                                warn "Service started but daemon not ready - may need more time to initialize"
                            fi
                            # The unit owns the daemon from here (Restart=always): a
                            # fallback flag set earlier, when the previous daemon's
                            # status could not be read, must not kill this one and
                            # start another by hand, racing the respawned unit for
                            # the RPC port.
                            SHOULD_START_DAEMON="false"
                        else
                            warn "Failed to restart service. Check: sudo systemctl status edamame_posture"
                            SHOULD_START_DAEMON="true"  # fall back to manual daemon start
                        fi
                    else
                        warn "systemd is not available in this environment (PID 1: $(ps -p 1 -o comm= 2>/dev/null | tr -d ' ' || echo 'unknown')). Skipping service enablement; start edamame_posture manually if needed."
                        SHOULD_START_DAEMON="true"  # fall back to manual daemon start when systemd missing
                    fi
                    ;;
            esac
    else
        info "✓ Service already running with valid credentials"
    fi
        
        # Show service status, without the journal (`-n 0`): the daemon's log
        # lines belong to `background-logs`, not to the installer's output
        case "$ID" in
            "alpine")
                if command -v rc-service >/dev/null 2>&1; then
                    $SUDO rc-service edamame_posture status 2>/dev/null || true
                fi
                ;;
            "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
                if command -v systemctl >/dev/null 2>&1 && systemd_available; then
                    $SUDO systemctl status edamame_posture.service --no-pager -n 0 || true
                fi
                ;;
        esac

        verify_rpc_responder_identity

        release_install_lock
}

# Verify installation
info ""
info "Verifying installation..."
# dash and ash cache the path of a command they already looked up. After the
# APT rollback purged /usr/bin/edamame_posture and the binary fallback
# installed /usr/local/bin/edamame_posture, `command -v` still answered the
# purged path and the verification failed with 127 on a working install.
hash -r 2>/dev/null || true
# Verify and start the binary this run installed or chose (BINARY_PATH), not
# whatever comes first on PATH: a stale copy earlier on PATH was verified and
# started in its place (self-hosted-win-2's Chocolatey 1.3.13, linux-4's
# /usr/local/bin fallback, 2026-10-01).
PATH_BINARY_PATH=$(command -v edamame_posture 2>/dev/null || true)
if [ -n "$BINARY_PATH" ] && [ -x "$BINARY_PATH" ]; then
    RESOLVED_BINARY_PATH="$BINARY_PATH"
else
    RESOLVED_BINARY_PATH="$PATH_BINARY_PATH"
    if [ -n "$RESOLVED_BINARY_PATH" ] && ! binary_fit_for_root "$RESOLVED_BINARY_PATH" "${ARTIFACT_DIGEST:-}"; then
        error "Installation verification failed. The program that was to be installed is not there (${BINARY_PATH:-no path}), and the one on PATH, $RESOLVED_BINARY_PATH, is not one this installer can check."
    fi
fi

if [ -z "$RESOLVED_BINARY_PATH" ]; then
    error "Installation verification failed. edamame_posture command not found."
fi

BINARY_PATH="$RESOLVED_BINARY_PATH"
set +e
VERSION_OUTPUT=$("$RESOLVED_BINARY_PATH" --version 2>&1)
VERSION_EXIT=$?
set -e
if [ $VERSION_EXIT -ne 0 ]; then
    if [ -n "$VERSION_OUTPUT" ]; then
        error "Installation verification failed. Unable to execute $RESOLVED_BINARY_PATH (exit code: $VERSION_EXIT): $VERSION_OUTPUT"
    fi
    error "Installation verification failed. Unable to execute $RESOLVED_BINARY_PATH (exit code: $VERSION_EXIT)."
fi
VERSION="${VERSION_OUTPUT:-unknown}"
if [ -n "$CONFIG_VERSION" ]; then
    INSTALLED_VERSION=$(printf '%s\n' "$VERSION_OUTPUT" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
    if [ "$INSTALLED_VERSION" != "$CONFIG_VERSION" ]; then
        error "Installation verification failed. $RESOLVED_BINARY_PATH is version ${INSTALLED_VERSION:-unknown}, not the requested ${CONFIG_VERSION} (--version): $VERSION_OUTPUT"
    fi
fi
info "✓ EDAMAME Posture installed successfully!"
info "  Version: $VERSION"
info "  Location: $RESOLVED_BINARY_PATH"
if [ -n "$PATH_BINARY_PATH" ] && [ "$PATH_BINARY_PATH" != "$RESOLVED_BINARY_PATH" ] \
    && ! [ "$PATH_BINARY_PATH" -ef "$RESOLVED_BINARY_PATH" ]; then
    warn "Another edamame_posture comes first on PATH: $PATH_BINARY_PATH."
    warn "  This installation is $RESOLVED_BINARY_PATH; a plain 'edamame_posture' command reaches the other copy. Remove it, or put $(dirname "$RESOLVED_BINARY_PATH") first on PATH."
fi

# Before the mode reaches the service configuration: a 2.4.1 service refuses
# it and would not start.
if ! agent_quarantine_supported "$RESOLVED_BINARY_PATH"; then
    error "--agent-kill-switch-policy quarantine needs edamame_posture 2.4.2 or later; the installed binary does not have it. Nothing was configured or started."
fi

# Configure service only if needed
if [ "$PLATFORM" = "linux" ] && [ "$SKIP_CONFIGURATION" != "true" ]; then
    configure_service
elif [ "$SKIP_CONFIGURATION" = "true" ]; then
    info "Service configuration skipped (already configured with matching credentials)"
    # Display status of the daemon (don't fail if daemon is down)
    info "Daemon status:"
    show_daemon_status "$RESOLVED_BINARY_PATH"
fi

# For non-service installations with credentials, start background daemon
# This includes: binary installs, Homebrew (macOS), Chocolatey (Windows)
# Excludes: APT/APK (they have systemd/OpenRC services managed by configure_service)
# BUT: If OpenRC service failed to start in configure_service, we override it here to force manual start
# Note: SHOULD_START_DAEMON may have been set to "true" inside configure_service() if OpenRC failed
if [ -z "$SHOULD_START_DAEMON" ] || [ "$SHOULD_START_DAEMON" != "true" ]; then
    SHOULD_START_DAEMON="false"
fi

info "Daemon start decision:"
if credentials_provided; then
    info "  Credentials provided: yes"
else
    info "  Credentials provided: no"
fi
info "  SKIP_CONFIGURATION: $SKIP_CONFIGURATION"
info "  INSTALLED_VIA_PACKAGE_MANAGER: $INSTALLED_VIA_PACKAGE_MANAGER"
info "  INSTALL_METHOD: $INSTALL_METHOD"
info "  SHOULD_START_DAEMON (current): $SHOULD_START_DAEMON"

# Determine if we should run in disconnected mode (no credentials but network monitoring enabled)
DISCONNECTED_MODE="false"
if ! credentials_provided; then
    if [ "$CONFIG_START_LANSCAN" = "true" ] || [ "$CONFIG_START_CAPTURE" = "true" ] || \
       [ -n "$CONFIG_WHITELIST" ] || [ "$CONFIG_CANCEL_ON_VIOLATION" = "true" ]; then
        DISCONNECTED_MODE="true"
        info "  Disconnected mode: enabled (network monitoring without credentials)"
    elif agentic_requested; then
        # The AI assistant needs a running daemon too; without this a
        # binary/pkg/brew/choco install asked only for --agentic-mode started
        # nothing.
        DISCONNECTED_MODE="true"
        info "  Disconnected mode: enabled (AI assistant without credentials)"
    fi
fi

if { credentials_provided || [ "$DISCONNECTED_MODE" = "true" ]; } && [ "$SKIP_CONFIGURATION" != "true" ]; then
    if [ "$SHOULD_START_DAEMON" = "true" ]; then
        # Already set to true by service failure fallback
        info "  Decision: Service failure fallback - will start daemon manually"
    elif [ "$INSTALL_METHOD" = "existing" ] && [ "$INSTALLED_VIA_PACKAGE_MANAGER" = "true" ] && [ "$PLATFORM" = "linux" ]; then
        # Reconfigure-only path on APT/APK hosts: configure_service already
        # restarted the managed unit. Never kill it for a background daemon.
        info "  Decision: Existing Linux package service - daemon managed by service"
        SHOULD_START_DAEMON="false"
    elif [ "$INSTALLED_VIA_PACKAGE_MANAGER" = "false" ]; then
        # Binary installation - always start daemon
        info "  Decision: Binary installation - will start daemon"
        SHOULD_START_DAEMON="true"
    elif [ "$INSTALL_METHOD" = "homebrew" ] || [ "$INSTALL_METHOD" = "chocolatey" ] || [ "$INSTALL_METHOD" = "pkg" ]; then
        # Desktop package installs on macOS/Windows don't install managed services.
        # The installer must start the daemon explicitly after the package lands.
        info "  Decision: Desktop package install - will start daemon"
        SHOULD_START_DAEMON="true"
    else
        info "  Decision: Service-based installation - daemon managed by service"
    fi
else
    info "  Decision: Skipping daemon start (no credentials/network config or already configured)"
fi

info "  SHOULD_START_DAEMON: $SHOULD_START_DAEMON"

# The agent kill switch needs edamame_posture 2.4.1 or later. A binary
# without it refuses the flag, and a daemon this script starts in the
# background would fail unseen: stop here instead.
if agent_kill_switch_requested; then
    if [ "$SHOULD_START_DAEMON" = "true" ]; then
        if ! binary_has_agent_kill_switch "$RESOLVED_BINARY_PATH"; then
            error "--agent-kill-switch-policy and --agent-kill-switch-attacks need edamame_posture 2.4.1 or later; the installed binary does not have them. Nothing was started."
        fi
    elif [ ! -f /etc/edamame_posture.conf ]; then
        warn "The agent kill switch modes are applied when a daemon starts with them: this run starts none, so they were not applied."
    elif ! binary_has_agent_kill_switch "$RESOLVED_BINARY_PATH"; then
        warn "The agent kill switch modes are written to the service configuration; they take effect with edamame_posture 2.4.1 or later."
    fi
fi

# The same for the AI details, which need edamame_posture 2.4.3 or later.
if [ -n "$CONFIG_EXPORT_AI_DETAILS" ] && [ "$CONFIG_EXPORT_AI_DETAILS" != "none" ]; then
    if [ "$SHOULD_START_DAEMON" = "true" ]; then
        if ! binary_has_ai_details "$RESOLVED_BINARY_PATH"; then
            error "--export-ai-details needs edamame_posture 2.4.3 or later; the installed binary does not have it. Nothing was started."
        fi
    elif [ ! -f /etc/edamame_posture.conf ]; then
        warn "--export-ai-details is applied when a daemon starts with it: this run starts none, so it was not applied."
    elif ! binary_has_ai_details "$RESOLVED_BINARY_PATH"; then
        warn "--export-ai-details is written to the service configuration; it takes effect with edamame_posture 2.4.3 or later."
    fi
fi

# The same for who names the network addresses, 2.4.3 or later too.
if [ -n "$CONFIG_NAME_LOOKUP" ]; then
    if [ "$SHOULD_START_DAEMON" = "true" ]; then
        if ! binary_has_name_lookup "$RESOLVED_BINARY_PATH"; then
            error "--name-lookup needs edamame_posture 2.4.3 or later; the installed binary does not have it. Nothing was started."
        fi
    elif [ ! -f /etc/edamame_posture.conf ]; then
        warn "--name-lookup is applied when a daemon starts with it: this run starts none, so it was not applied."
    elif ! binary_has_name_lookup "$RESOLVED_BINARY_PATH"; then
        warn "--name-lookup is written to the service configuration; it takes effect with edamame_posture 2.4.3 or later."
    fi
fi

# The same for the usage statistics and the crash reports turned off.
if [ "$CONFIG_USAGE_STATISTICS" = "off" ] || [ "$CONFIG_CRASH_REPORTS" = "off" ]; then
    if [ "$SHOULD_START_DAEMON" = "true" ]; then
        if ! binary_has_report_opt_outs "$RESOLVED_BINARY_PATH"; then
            error "--no-usage-statistics and --no-crash-reports need edamame_posture 2.4.3 or later; the installed binary does not have them. Nothing was started."
        fi
    elif [ ! -f /etc/edamame_posture.conf ]; then
        warn "--no-usage-statistics and --no-crash-reports are applied when a daemon starts with them: this run starts none, so they were not applied."
    elif ! binary_has_report_opt_outs "$RESOLVED_BINARY_PATH"; then
        warn "--no-usage-statistics and --no-crash-reports are written to the service configuration; they take effect with edamame_posture 2.4.3 or later."
    fi
fi

if [ "$SHOULD_START_DAEMON" = "true" ]; then
    info ""
    if [ "$DISCONNECTED_MODE" = "true" ]; then
        info "Starting background daemon in disconnected mode..."
    else
        info "Starting background daemon with provided credentials..."
    fi
    
    # Stop any existing daemon before starting a new one
    # This is important on Windows/macOS where the daemon might be running with different credentials
    info "Stopping any existing daemon..."
    stop_existing_posture || true
    # On Windows, TCP ports may linger in TIME_WAIT after process exit;
    # allow extra time for the OS to release the listening port
    if [ "$PLATFORM" = "windows" ]; then
        sleep 5
    else
        sleep 2
    fi
    
    # AI configuration is handled via environment variables
    # The daemon reads: EDAMAME_LLM_API_KEY (for all LLM providers: edamame, claude, openai, bedrock, mistral),
    #                   EDAMAME_LLM_BASE_URL (for ollama), EDAMAME_LLM_REGION (for bedrock)
    # A key given with --llm-api-key lived only in CONFIG_LLM_API_KEY, so the
    # background daemon started without it. Export it (never on the command
    # line, where ps would show it); $SUDO preserves it (`sudo_env_flag`:
    # `-E`, or the named list sudo-rs needs).
    AGENTIC_PROVIDER_NAME="$CONFIG_AGENTIC_PROVIDER"
    [ "$AGENTIC_PROVIDER_NAME" = "none" ] && AGENTIC_PROVIDER_NAME=""
    # The PIN reaches the daemon in its environment, never on its command
    # line; like the LLM key it relies on $SUDO keeping the environment.
    if [ "$DISCONNECTED_MODE" != "true" ] && [ -n "$CONFIG_PIN" ]; then
        export EDAMAME_PIN="$CONFIG_PIN"
        if [ "$SUDO" = "doas" ]; then
            warn "doas preserves the environment only with a keepenv rule; without one the daemon will not see EDAMAME_PIN."
        fi
    fi
    if [ "$CONFIG_AGENTIC_MODE" != "disabled" ] && [ "$CONFIG_AGENTIC_MODE" != "off" ]; then
        if [ -n "$CONFIG_LLM_API_KEY" ]; then
            export EDAMAME_LLM_API_KEY="$CONFIG_LLM_API_KEY"
        fi
        if [ -n "$CONFIG_LLM_BASE_URL" ]; then
            export EDAMAME_LLM_BASE_URL="$CONFIG_LLM_BASE_URL"
        fi
        if [ -n "$CONFIG_LLM_MODEL" ]; then
            export EDAMAME_LLM_MODEL="$CONFIG_LLM_MODEL"
        fi
        if [ -n "$CONFIG_LLM_REGION" ]; then
            export EDAMAME_LLM_REGION="$CONFIG_LLM_REGION"
        fi
        if [ -z "$CONFIG_LLM_API_KEY" ] && [ -z "$CONFIG_LLM_BASE_URL" ]; then
            warn "Agentic mode '$CONFIG_AGENTIC_MODE' requested without EDAMAME_LLM_API_KEY / EDAMAME_LLM_BASE_URL;"
            warn "the daemon will not be able to adjudicate anything."
        fi
        if [ "$SUDO" = "doas" ]; then
            warn "doas preserves the environment only with a keepenv rule; without one the daemon will not see the LLM key."
        fi

        if [ -n "$CONFIG_SLACK_BOT_TOKEN" ]; then
            export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="$CONFIG_SLACK_BOT_TOKEN"
        fi
        if [ -n "$CONFIG_SLACK_ACTIONS_CHANNEL" ]; then
            export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="$CONFIG_SLACK_ACTIONS_CHANNEL"
        fi
        if [ -n "$CONFIG_SLACK_ESCALATIONS_CHANNEL" ]; then
            export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="$CONFIG_SLACK_ESCALATIONS_CHANNEL"
        fi
    fi
    
    info "Starting daemon in background..."
    
    # Build daemon command inside a subshell
    (
        NOHUP_CMD=""
        if command -v nohup >/dev/null 2>&1; then
            NOHUP_CMD="nohup"
        fi

        # Use different command based on mode
        if [ "$DISCONNECTED_MODE" = "true" ]; then
            # Disconnected mode - no credentials required
            set -- background-start-disconnected
        else
            # Connected mode - requires credentials
            # The PIN is in EDAMAME_PIN (exported above), not on argv.
            set -- start \
                --user "$CONFIG_USER" \
                --domain "$CONFIG_DOMAIN"
            # Binaries before 2.0.2 ignore EDAMAME_PIN. The posture action runs
            # this raw-main script against the latest RELEASE, so a binary that
            # does not know --pin-file still gets the PIN on argv (otherwise it
            # starts unconnected: the 2026-09-28 regression).
            if [ -n "$CONFIG_PIN" ] && ! binary_reads_pin_env "$RESOLVED_BINARY_PATH"; then
                set -- "$@" --pin "$CONFIG_PIN"
            fi
            
            [ -n "$CONFIG_DEVICE_ID" ] && set -- "$@" --device-id "$CONFIG_DEVICE_ID"
        fi
        
        # Common options for both modes
        [ "$CONFIG_START_LANSCAN" = "true" ] && set -- "$@" --network-scan
        [ "$CONFIG_START_CAPTURE" = "true" ] && set -- "$@" --packet-capture
        [ -n "$CONFIG_WHITELIST" ] && set -- "$@" --whitelist "$CONFIG_WHITELIST"
        [ "$CONFIG_FAIL_ON_WHITELIST" = "true" ] && set -- "$@" --fail-on-whitelist
        [ "$CONFIG_FAIL_ON_BLACKLIST" = "true" ] && set -- "$@" --fail-on-blacklist
        [ "$CONFIG_FAIL_ON_FINDINGS" = "true" ] && set -- "$@" --fail-on-findings
        [ "$CONFIG_CANCEL_ON_VIOLATION" = "true" ] && set -- "$@" --cancel-on-violation
        [ "$CONFIG_INCLUDE_LOCAL_TRAFFIC" = "true" ] && set -- "$@" --include-local-traffic
        # The agent kill switch (checked above: this binary has the flags).
        [ -n "$CONFIG_AGENT_KILL_SWITCH_POLICY" ] && set -- "$@" --agent-kill-switch-policy "$CONFIG_AGENT_KILL_SWITCH_POLICY"
        [ -n "$CONFIG_AGENT_KILL_SWITCH_ATTACKS" ] && set -- "$@" --agent-kill-switch-attacks "$CONFIG_AGENT_KILL_SWITCH_ATTACKS"
        # The AI details shared with the Hub (checked above too).
        [ -n "$CONFIG_EXPORT_AI_DETAILS" ] && [ "$CONFIG_EXPORT_AI_DETAILS" != "none" ] && set -- "$@" --export-ai-details "$CONFIG_EXPORT_AI_DETAILS"
        # Who names the network addresses (checked above too).
        [ -n "$CONFIG_NAME_LOOKUP" ] && set -- "$@" --name-lookup "$CONFIG_NAME_LOOKUP"
        # The usage statistics and the crash reports (checked above too).
        [ "$CONFIG_USAGE_STATISTICS" = "off" ] && set -- "$@" --no-usage-statistics
        [ "$CONFIG_CRASH_REPORTS" = "off" ] && set -- "$@" --no-crash-reports
        
        if [ "$CONFIG_AGENTIC_MODE" = "off" ]; then
            set -- "$@" --agentic-mode off
        elif [ "$CONFIG_AGENTIC_MODE" != "disabled" ]; then
            set -- "$@" --agentic-mode "$CONFIG_AGENTIC_MODE"
            [ -n "$AGENTIC_PROVIDER_NAME" ] && set -- "$@" --agentic-provider "$AGENTIC_PROVIDER_NAME"
            if [ -n "$CONFIG_AGENTIC_INTERVAL" ] && [ "$CONFIG_AGENTIC_INTERVAL" != "3600" ]; then
                set -- "$@" --agentic-interval "$CONFIG_AGENTIC_INTERVAL"
            fi
        fi
        
        if [ -n "$SUDO" ]; then
            if [ -n "$NOHUP_CMD" ]; then
                $SUDO $NOHUP_CMD "$RESOLVED_BINARY_PATH" "$@" >/dev/null 2>&1 &
            else
                $SUDO "$RESOLVED_BINARY_PATH" "$@" >/dev/null 2>&1 &
            fi
        else
            if [ -n "$NOHUP_CMD" ]; then
                $NOHUP_CMD "$RESOLVED_BINARY_PATH" "$@" >/dev/null 2>&1 &
            else
                "$RESOLVED_BINARY_PATH" "$@" >/dev/null 2>&1 &
            fi
        fi
    )
    
    info "✓ Background daemon started"
    
    # Wait for daemon to be ready with retry logic
    if wait_for_daemon_ready "$RESOLVED_BINARY_PATH" 30; then
        show_daemon_status "$RESOLVED_BINARY_PATH"
    else
        warn "Daemon may not have started correctly - check logs for details"
        show_daemon_status "$RESOLVED_BINARY_PATH"
    fi
fi

info ""
info "Quick Start:"
if [ "$PLATFORM" = "windows" ]; then
    info "  ${BINARY_PATH} score                 # Check security posture"
    info "  ${BINARY_PATH} remediate             # Auto-fix security issues"
    info "  ${BINARY_PATH} --help                # See all commands"
else
    info "  sudo edamame_posture score          # Check security posture"
    info "  sudo edamame_posture remediate      # Auto-fix security issues"
    info "  edamame_posture --help              # See all commands"
fi

if [ -f "/etc/edamame_posture.conf" ]; then
    info ""
    info "Service Management:"
    info "  sudo systemctl status edamame_posture   # Check service status"
    info "  sudo systemctl restart edamame_posture  # Restart service"
    info "  sudo nano /etc/edamame_posture.conf     # Edit configuration"
fi

write_state_file
}

{ edamame_install_main "$@"; }
