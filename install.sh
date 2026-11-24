#!/bin/sh
# EDAMAME Posture Installer
# Usage: curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/edamametechnologies/edamame_posture_cli/main/install.sh | sh -s -- [OPTIONS]
#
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

show_daemon_status() {
    local binary="$1"
    info "Daemon status:"
    set +e  # Temporarily disable exit on error
    STATUS=$($binary status 2>&1)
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
    command -v edamame_posture >/dev/null 2>&1 || return 0

    _vri_status=$($SUDO edamame_posture status 2>/dev/null) || return 0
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
    if [ ! -e "$EDAMAME_INSTALL_LOCK" ]; then
        touch "$EDAMAME_INSTALL_LOCK" 2>/dev/null || {
            $SUDO touch "$EDAMAME_INSTALL_LOCK" 2>/dev/null || return 0
            $SUDO chmod 666 "$EDAMAME_INSTALL_LOCK" 2>/dev/null || true
        }
    fi
    # Only redirect once writability is known: a failing `exec` redirection
    # terminates a non-interactive POSIX shell outright.
    [ -w "$EDAMAME_INSTALL_LOCK" ] || return 0
    exec 9>>"$EDAMAME_INSTALL_LOCK"

    if flock -w "${EDAMAME_INSTALL_LOCK_WAIT:-300}" 9 2>/dev/null; then
        INSTALL_LOCK_HELD="true"
    else
        warn "Timed out waiting for $EDAMAME_INSTALL_LOCK; continuing without it"
        exec 9>&-
    fi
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

wait_for_daemon_ready() {
    local binary="$1"
    local max_wait="${2:-30}"  # Default 30 seconds timeout
    local wait_interval=2
    local elapsed=0
    
    info "Waiting for daemon to be ready (max ${max_wait}s)..."
    
    while [ $elapsed -lt $max_wait ]; do
        set +e
        $binary status >/dev/null 2>&1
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
    if [ $status -ne 0 ] && [ -n "$SUDO" ]; then
        info "Retrying 'get-core-info' with $SUDO for ${label}..."
        set +e
        output=$($SUDO "$binary" get-core-info 2>&1)
        status=$?
        set -e
    fi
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

REPO_BASE_URL="https://github.com/edamametechnologies/edamame_posture_cli"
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
#   Sets SVC_AGENTIC_CHANGED=true when mode, provider, interval or any
#   credential slot differs from the current conf.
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

    SVC_AGENTIC_CHANGED="false"
    if [ "$SVC_AGENTIC_MODE" != "$_rsc_prev_mode" ] || \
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
        [ -n "${CONFIG_SLACK_ESCALATIONS_CHANNEL:-}" ]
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
        if command -v edamame_posture >/dev/null 2>&1; then
            if [ -n "$SUDO" ]; then
                $SUDO edamame_posture stop >/dev/null 2>&1 || true
            else
                edamame_posture stop >/dev/null 2>&1 || true
            fi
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

# How to get a posture anyway: this installer cannot pin a version.
no_version_fallback_hint() {
    printf 'This installer has no option to pin a version and does not fall back to an older release: run it again later, or install a release by hand from %s/releases.' "$REPO_BASE_URL"
}

fetch_latest_version() {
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
            json=$(curl --connect-timeout 10 --max-time 30 -fsSL -H "Authorization: token $GITHUB_TOKEN" "$api_url" 2>/dev/null) || json=""
        else
            json=$(curl --connect-timeout 10 --max-time 30 -fsSL "$api_url" 2>/dev/null) || json=""
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            json=$(wget --timeout=30 -q -O - --header="Authorization: token $GITHUB_TOKEN" "$api_url" 2>/dev/null) || json=""
        else
            json=$(wget --timeout=30 -q -O - "$api_url" 2>/dev/null) || json=""
        fi
    fi
    echo "$json" | grep -m1 '"tag_name"' | sed -E 's/.*"v?([^"]+)".*/\1/' | sed 's/^v//'
}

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
            echo "armv7-unknown-linux-gnueabihf"
            ;;
        *)
            error "Unsupported Linux architecture: $arch"
            ;;
    esac
}

fetch_release_feed() {
    if [ -n "$GITHUB_RELEASES_RESPONSE" ]; then
        return 0
    fi
    local api="https://api.github.com/repos/edamametechnologies/edamame_posture_cli/releases?per_page=2"
    local response=""
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            response=$(curl --connect-timeout 10 --max-time 30 -fsSL -H "Authorization: token $GITHUB_TOKEN" "$api" 2>/dev/null) || response=""
        else
            response=$(curl --connect-timeout 10 --max-time 30 -fsSL "$api" 2>/dev/null) || response=""
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            response=$(wget --timeout=30 -q -O - --header="Authorization: token $GITHUB_TOKEN" "$api" 2>/dev/null) || response=""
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

fetch_latest_release_tag() {
    if [ -n "$LATEST_RELEASE_TAG_PRIMARY" ]; then
        return 0
    fi
    if fetch_release_feed; then
        local response="$GITHUB_RELEASES_RESPONSE"
        if [ -n "$response" ]; then
            local tags
            tags=$(printf '%s\n' "$response" | awk -F\" '/"tag_name"/ {gsub(/^v/, "", $4); if($4!="") print $4}')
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
#   cannot be read stops it too -- or, with "fallback", sets VERIFY_ERROR and
#   returns 1 for a caller that has another way to install. A release that
#   publishes no checksum returns 0 with a warning.
verify_release_download() {
    local version="$1"
    local asset="$2"
    local file="$3"
    local label="$4"
    local on_failure="${5:-stop}"
    local actual=""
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
            warn "Release v${version} publishes no checksum for ${asset} (no SHA256SUMS, no GitHub asset digest): installing it unverified."
            return 0
            ;;
    esac
    rm -f "$file"
    VERIFY_ERROR="Cannot verify ${asset} of v${version}: ${ASSET_DIGEST_DETAIL}. Not installing a download that cannot be checked against the checksum its release publishes; run the installer again in a few minutes (a release that is still being published lists a new asset in its SHA256SUMS shortly after uploading it)."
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
            suffix=$(determine_linux_suffix "$LINUX_ARCH_NORMALIZED" "$libc_flavor")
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
        log_core_info_for_binary "$target_path" "existing edamame_posture binary"
        existing_binary_mode="verify"
    fi

    if [ "$existing_binary_mode" = "verify" ]; then
        if [ -n "$download_digest" ]; then
            if check_file_checksum "$target_path" "$download_digest"; then
                info "Existing binary matches release checksum; reusing cached binary."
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
    local state_dir
    state_dir=$(dirname "$STATE_FILE")
    mkdir -p "$state_dir" 2>/dev/null || true
    cat > "$STATE_FILE" <<EOF
binary_path=${BINARY_PATH}
install_method=${INSTALL_METHOD:-unknown}
installed_via_package_manager=${INSTALLED_VIA_PACKAGE_MANAGER:-false}
binary_already_present=${BINARY_ALREADY_PRESENT}
platform=${PLATFORM}
EOF
    STATE_FILE_WRITTEN="true"
}

install_linux_via_apk() {
    info "Installing via Alpine APK..."

    REPO_URL="https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main"

    if ! grep -q "$REPO_URL" /etc/apk/repositories 2>/dev/null; then
        info "Adding EDAMAME APK repository..."

        KEY_URL_MAIN="https://edamame.s3.eu-west-1.amazonaws.com/repo/alpine/v3.15/main/${ARCH}/edamame.rsa.pub"

        if command -v wget >/dev/null 2>&1; then
            wget -q -O /tmp/edamame.rsa.pub "$KEY_URL_MAIN" || \
            warn "Failed to download signing key"
        elif command -v curl >/dev/null 2>&1; then
            curl -sL -o /tmp/edamame.rsa.pub "$KEY_URL_MAIN" || \
            warn "Failed to download signing key"
        else
            error "Neither wget nor curl found. Please install one of them."
        fi

        if [ -f /tmp/edamame.rsa.pub ]; then
            $SUDO cp /tmp/edamame.rsa.pub /etc/apk/keys/edamame.rsa.pub
            info "Signing key installed"
        fi

        echo "$REPO_URL" | $SUDO tee -a /etc/apk/repositories >/dev/null
        info "Repository added"
    fi

    info "Updating package list..."
    $SUDO apk update < /dev/null

    info "Installing edamame-posture (upgrading if already installed)..."
    $SUDO apk add --no-cache --upgrade edamame-posture < /dev/null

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
    $SUDO dpkg --purge --force-remove-reinstreq edamame-posture 2>/dev/null || true
    $SUDO apt-get -o DPkg::Lock::Timeout=300 remove -y --purge edamame-posture 2>/dev/null || true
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
apt_install_posture_package() {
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
    [ -f /etc/apt/sources.list.d/edamame.list ] || return 0
    $SUDO apt-get update -qq \
        -o Dir::Etc::sourcelist=sources.list.d/edamame.list \
        -o Dir::Etc::sourceparts=- \
        -o APT::Get::List-Cleanup=0 < /dev/null >/dev/null 2>&1 || true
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

    set +e
    $SUDO apt-get update -qq 2>/dev/null < /dev/null
    local exit_code=$?
    set -e
    return $exit_code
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
        $SUDO apt-get install -y "$pkg" 2>/dev/null < /dev/null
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
        if ! $SUDO apt-get install -y libgtk-3-0t64 2>/dev/null < /dev/null; then
            warn "Failed to install libgtk-3-0t64, falling back to libgtk-3-0"
            $SUDO apt-get install -y libgtk-3-0 2>/dev/null < /dev/null || true
        fi
    else
        info "Installing GTK3 runtime libraries (libgtk-3-0)..."
        $SUDO apt-get install -y libgtk-3-0 2>/dev/null < /dev/null || true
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

install_linux_via_apt() {
    info "Installing via APT..."
    APT_UPDATE_NEEDED="false"
    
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

    if ! grep -q "edamame.s3.eu-west-1.amazonaws.com/repo" /etc/apt/sources.list.d/edamame.list 2>/dev/null; then
        info "Adding EDAMAME APT repository..."

        if ! command -v gpg >/dev/null 2>&1; then
            info "Installing gnupg..."
            $SUDO apt-get install -y gnupg < /dev/null 2>/dev/null || {
                warn "Failed to install gnupg without update, trying with update..."
                $SUDO apt-get update -qq < /dev/null
                $SUDO apt-get install -y gnupg < /dev/null
            }
        fi

        if ! command -v wget >/dev/null 2>&1 && ! command -v curl >/dev/null 2>&1; then
            info "Installing wget..."
            $SUDO apt-get install -y wget < /dev/null 2>/dev/null || {
                warn "Failed to install wget without update, trying with update..."
                $SUDO apt-get update -qq < /dev/null
                $SUDO apt-get install -y wget < /dev/null
            }
        fi

        if command -v wget >/dev/null 2>&1; then
            wget -q -O - https://edamame.s3.eu-west-1.amazonaws.com/repo/public.key | \
                $SUDO gpg --dearmor -o /usr/share/keyrings/edamame.gpg
        else
            curl -sL https://edamame.s3.eu-west-1.amazonaws.com/repo/public.key | \
                $SUDO gpg --dearmor -o /usr/share/keyrings/edamame.gpg
        fi
        info "GPG key imported"

        DEB_ARCH=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
        echo "deb [arch=${DEB_ARCH} signed-by=/usr/share/keyrings/edamame.gpg] https://edamame.s3.eu-west-1.amazonaws.com/repo stable main" | \
            $SUDO tee /etc/apt/sources.list.d/edamame.list >/dev/null
        info "Repository added"
        APT_UPDATE_NEEDED="true"
    fi

    # Decide if we really need to refresh package lists
    if ! dpkg -l edamame-posture 2>/dev/null | grep -q "^ii"; then
        APT_UPDATE_NEEDED="true"
    elif apt list --upgradable 2>/dev/null | grep -q "^edamame-posture/"; then
        APT_UPDATE_NEEDED="true"
    fi

    if [ "$APT_UPDATE_NEEDED" = "true" ]; then
        info "Updating package list..."
        $SUDO apt-get update -qq < /dev/null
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
    case "$PLATFORM" in
        linux|macos)
            INSTALL_DIR="/usr/local/bin"
            ;;
        windows)
            INSTALL_DIR="$HOME"
            ;;
        *)
            INSTALL_DIR="$HOME"
            ;;
    esac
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
DAEMON_ENV_NAMES="CI,GITHUB_ACTIONS,GITHUB_RUN_ID,GITHUB_REPOSITORY,GITLAB_CI,CI_PIPELINE_ID,CI_PROJECT_ID,JENKINS_HOME,CIRCLECI,TRAVIS,TF_BUILD,BITBUCKET_BUILD_NUMBER,TEAMCITY_VERSION,DRONE,BUILDKITE,CODEBUILD_BUILD_ID,BUILDER_OUTPUT,EDAMAME_PIN,EDAMAME_LLM_API_KEY,EDAMAME_LLM_BASE_URL,EDAMAME_LLM_MODEL,EDAMAME_LLM_REGION,EDAMAME_AGENTIC_SLACK_BOT_TOKEN,EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL,EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL,EDAMAME_AGENTIC_WEBHOOK_ACTIONS_TOKEN,EDAMAME_TELEGRAM_BOT_TOKEN,EDAMAME_TELEGRAM_CHAT_ID,EDAMAME_TELEGRAM_ALLOWED_USER_IDS,EDAMAME_TELEGRAM_INTERACTIVE_ENABLED,EDAMAME_CANCEL_PIPELINE_SCRIPT,EDAMAME_EXPORT_TO_PORTAL,GH_TOKEN,GH_TOKEN_FILE,GITLAB_TOKEN,EDAMAME_LOG_LEVEL,RUST_LOG,RUST_BACKTRACE"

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
# same environment and logs no value. Whether sudo-rs logs the values of the
# list is not verified.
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
            if su -c "apt-get update -qq && apt-get install -y sudo" >/dev/null; then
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

# Fix broken package state at the very start, before any operations
# This prevents dpkg errors when other packages are installed (e.g., in workflows)
if [ "$PLATFORM" = "linux" ] && command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    fix_broken_package_state || true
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
    
    if [ "$IS_PACKAGE_INSTALL" = "true" ]; then
        # For package installations, check if update is available
        info "Checking if package is up to date..."
        NEEDS_UPGRADE="false"
        
        if [ "$PLATFORM" = "linux" ]; then
            if command -v apt-get >/dev/null 2>&1; then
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
    if [ -n "$SUDO" ]; then
        STATUS_OUTPUT=$($SUDO "$EXISTING_BINARY" status 2>&1)
        STATUS_EXIT_CODE=$?
    else
        STATUS_OUTPUT=$("$EXISTING_BINARY" status 2>&1)
        STATUS_EXIT_CODE=$?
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
        warn "Package install not supported or unsupported glibc version detected. Using musl binary."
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
        # failed lookup or download falls back to it instead of stopping.
        if ! install_binary_release "windows" "" fallback; then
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
            local status_exit_code
            STATUS_OUTPUT=$($SUDO edamame_posture status 2>&1)
            status_exit_code=$?
            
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
                        if edamame_posture status >/dev/null 2>&1; then
                            info "Daemon is already running (likely started by APK postinst)"
                            show_daemon_status "edamame_posture"
                            # Stop it first so we can restart with proper credentials
                            info "Stopping existing daemon to reconfigure with provided credentials..."
                            edamame_posture stop >/dev/null 2>&1 || true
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
        
        # Show service status
        case "$ID" in
            "alpine")
                if command -v rc-service >/dev/null 2>&1; then
                    $SUDO rc-service edamame_posture status 2>/dev/null || true
                fi
                ;;
            "ubuntu"|"debian"|"raspbian"|"pop"|"linuxmint"|"elementary"|"zorin")
                if command -v systemctl >/dev/null 2>&1 && systemd_available; then
                    $SUDO systemctl status edamame_posture.service --no-pager || true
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
info "✓ EDAMAME Posture installed successfully!"
info "  Version: $VERSION"
info "  Location: $RESOLVED_BINARY_PATH"
if [ -n "$PATH_BINARY_PATH" ] && [ "$PATH_BINARY_PATH" != "$RESOLVED_BINARY_PATH" ] \
    && ! [ "$PATH_BINARY_PATH" -ef "$RESOLVED_BINARY_PATH" ]; then
    SHADOW_VERSION=$("$PATH_BINARY_PATH" --version 2>/dev/null | head -n 1 || true)
    warn "Another edamame_posture comes first on PATH: $PATH_BINARY_PATH (${SHADOW_VERSION:-version unknown})."
    warn "  This installation is $RESOLVED_BINARY_PATH; a plain 'edamame_posture' command reaches the other copy. Remove it, or put $(dirname "$RESOLVED_BINARY_PATH") first on PATH."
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

