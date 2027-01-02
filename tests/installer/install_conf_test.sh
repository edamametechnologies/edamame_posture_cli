#!/usr/bin/env bash
# Function-level tests for the service-conf merge in install.sh and the conf
# parser in linux/edamame_posture_daemon.sh. No root, no network, no package
# manager: runs on macOS and Linux with plain bash.
#
#   bash tests/installer/install_conf_test.sh
#
# Covers the 2.0.1 regressions: the agentic mode and the LLM key must reach
# the service conf, survive re-runs (with the same, fewer or no options), be
# written 0600, never be printed, and be handed to the daemon at start.
# 2.0.2: the PIN reaches the daemon through EDAMAME_PIN, never argv; the
# llm_model / llm_base_url keys; agentic_mode "off"; confs written before a
# key existed read it as its default.
#
# The CONFIG_* / SUDO assignments are read by the sourced install.sh functions.
# shellcheck disable=SC2034

set -u

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_SH="$REPO_ROOT/install.sh"
WRAPPER="$REPO_ROOT/linux/edamame_posture_daemon.sh"
PACKAGED_CONF="$REPO_ROOT/linux/edamame_posture.conf"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"; }
not_ok() { FAIL=$((FAIL + 1)); printf 'FAIL - %s\n' "$1"; }
assert_eq() {
    if [ "$2" = "$3" ]; then ok "$1"; else not_ok "$1 (expected [$3], got [$2])"; fi
}

file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}
file_mtime() {
    stat -c '%Y' "$1" 2>/dev/null || stat -f '%m' "$1"
}

# Load the installer's functions only (the lib guard stops before argument
# parsing and every side effect).
# shellcheck disable=SC1090
EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
set +e
SUDO=""

reset_run() {
    CONFIG_USER=""; CONFIG_DOMAIN=""; CONFIG_PIN=""; CONFIG_DEVICE_ID=""
    CONFIG_AGENTIC_MODE="disabled"; CONFIG_AGENTIC_MODE_SET="false"
    CONFIG_AGENTIC_PROVIDER=""; CONFIG_AGENTIC_PROVIDER_SET="false"
    CONFIG_AGENTIC_INTERVAL="3600"; CONFIG_AGENTIC_INTERVAL_SET="false"
    CONFIG_LLM_API_KEY=""; CONFIG_LLM_BASE_URL=""; CONFIG_LLM_MODEL=""; CONFIG_LLM_REGION=""
    CONFIG_SLACK_BOT_TOKEN=""; CONFIG_SLACK_ACTIONS_CHANNEL=""; CONFIG_SLACK_ESCALATIONS_CHANNEL=""
    CONFIG_NETWORK_SET="false"
    CONFIG_START_LANSCAN="false"; CONFIG_START_CAPTURE="false"; CONFIG_WHITELIST=""
    CONFIG_FAIL_ON_WHITELIST="false"; CONFIG_FAIL_ON_BLACKLIST="false"; CONFIG_FAIL_ON_FINDINGS="false"
    CONFIG_CANCEL_ON_VIOLATION="false"; CONFIG_INCLUDE_LOCAL_TRAFFIC="false"
    CONFIG_AGENT_KILL_SWITCH_POLICY=""; CONFIG_AGENT_KILL_SWITCH_ATTACKS=""
    CONFIG_EXPORT_AI_DETAILS=""
    CONFIG_NAME_LOOKUP=""
    CONFIG_USAGE_STATISTICS=""; CONFIG_CRASH_REPORTS=""
}

# One configure pass: merge over $1, write it back 0600.
run_configure() {
    resolve_service_conf "$1"
    render_service_conf > "$WORK/render.tmp"
    write_service_conf "$WORK/render.tmp" "$1"
}

KEY='edm_live_TESTKEY_0123456789'
CONF="$WORK/edamame_posture.conf"

# --- 1. fresh apt install: packaged conf + --agentic-mode analyze + key ----
cp "$PACKAGED_CONF" "$CONF"
chmod 644 "$CONF"
assert_eq "packaged conf: inline comment is not read as the device id" \
    "$(conf_yaml_value "$CONF" edamame_device_id)" ""
assert_eq "packaged conf: unquoted-with-comment value parsed" \
    "$(conf_yaml_value "$CONF" start_lanscan)" "false"
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="edamame"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="$KEY"
if service_conf_requested; then ok "agentic request counts as configuration"; else not_ok "agentic request counts as configuration"; fi
run_configure "$CONF"
assert_eq "fresh: agentic_mode persisted" "$(conf_yaml_value "$CONF" agentic_mode)" "analyze"
assert_eq "fresh: agentic_provider persisted" "$(conf_yaml_value "$CONF" agentic_provider)" "edamame"
assert_eq "fresh: llm_api_key persisted" "$(conf_yaml_value "$CONF" llm_api_key)" "$KEY"
assert_eq "fresh: agentic change detected" "$SVC_AGENTIC_CHANGED" "true"
assert_eq "fresh: conf tightened to 0600" "$(file_mode "$CONF")" "600"
assert_eq "fresh: single llm_api_key entry" "$(grep -c '^llm_api_key:' "$CONF")" "1"
assert_eq "fresh: single agentic_mode entry" "$(grep -c '^agentic_mode:' "$CONF")" "1"

# --- 2. same args again: idempotent, untouched, no restart trigger --------
cp "$CONF" "$WORK/before"
touch -t 202001010000 "$CONF"
MTIME_BEFORE="$(file_mtime "$CONF")"
run_configure "$CONF"
assert_eq "re-run same args: no agentic change" "$SVC_AGENTIC_CHANGED" "false"
assert_eq "re-run same args: conf left untouched" "$CONF_CHANGED" "false"
assert_eq "re-run same args: mtime unchanged" "$(file_mtime "$CONF")" "$MTIME_BEFORE"
if cmp -s "$CONF" "$WORK/before"; then ok "re-run same args: byte-identical"; else not_ok "re-run same args: byte-identical"; fi

# --- 3. no args at all: nothing requested, nothing wiped ------------------
reset_run
if service_conf_requested; then not_ok "no-arg run requests nothing"; else ok "no-arg run requests nothing"; fi
run_configure "$CONF"
assert_eq "no-arg run: agentic_mode kept" "$(conf_yaml_value "$CONF" agentic_mode)" "analyze"
assert_eq "no-arg run: key kept" "$(conf_yaml_value "$CONF" llm_api_key)" "$KEY"
assert_eq "no-arg run: no agentic change" "$SVC_AGENTIC_CHANGED" "false"

# --- 4. credentials only: agentic mode and key survive --------------------
reset_run
CONFIG_USER="runner"; CONFIG_DOMAIN="example.com"; CONFIG_PIN="123456"; CONFIG_DEVICE_ID="ci-1"
run_configure "$CONF"
assert_eq "creds-only run: user written" "$(conf_yaml_value "$CONF" edamame_user)" "runner"
assert_eq "creds-only run: agentic_mode kept" "$(conf_yaml_value "$CONF" agentic_mode)" "analyze"
assert_eq "creds-only run: provider kept" "$(conf_yaml_value "$CONF" agentic_provider)" "edamame"
assert_eq "creds-only run: key kept" "$(conf_yaml_value "$CONF" llm_api_key)" "$KEY"
assert_eq "creds-only run: no agentic change" "$SVC_AGENTIC_CHANGED" "false"

# --- 5. agentic-only reconfigure keeps the Hub credentials ----------------
reset_run
CONFIG_AGENTIC_MODE="auto"; CONFIG_AGENTIC_MODE_SET="true"
run_configure "$CONF"
assert_eq "agentic-only run: mode updated" "$(conf_yaml_value "$CONF" agentic_mode)" "auto"
assert_eq "agentic-only run: change detected" "$SVC_AGENTIC_CHANGED" "true"
assert_eq "agentic-only run: user kept" "$(conf_yaml_value "$CONF" edamame_user)" "runner"
assert_eq "agentic-only run: pin kept" "$(conf_yaml_value "$CONF" edamame_pin)" "123456"
assert_eq "agentic-only run: device id kept" "$(conf_yaml_value "$CONF" edamame_device_id)" "ci-1"

# --- 6. provider routing: a Claude key goes to claude_api_key -------------
reset_run
CONFIG_AGENTIC_PROVIDER="claude"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="sk-ant-TEST"
run_configure "$CONF"
assert_eq "claude: key in claude slot" "$(conf_yaml_value "$CONF" claude_api_key)" "sk-ant-TEST"
assert_eq "claude: portal slot untouched" "$(conf_yaml_value "$CONF" llm_api_key)" "$KEY"
reset_run
CONFIG_AGENTIC_PROVIDER="none"; CONFIG_AGENTIC_PROVIDER_SET="true"
resolve_service_conf "$CONF"
assert_eq "provider 'none' normalises to empty" "$SVC_AGENTIC_PROVIDER" ""

# --- 7. awkward key: escaping round-trips and stays stable ----------------
AWK_CONF="$WORK/awkward.conf"
AWK_KEY='k\e"y #not-a-comment'
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_LLM_API_KEY="$AWK_KEY"
run_configure "$AWK_CONF"
assert_eq "new conf created 0600" "$(file_mode "$AWK_CONF")" "600"
assert_eq "escaped key reads back" "$(conf_yaml_value "$AWK_CONF" llm_api_key)" "$AWK_KEY"
cp "$AWK_CONF" "$WORK/awk_before"
reset_run
run_configure "$AWK_CONF"
if cmp -s "$AWK_CONF" "$WORK/awk_before"; then ok "escaped key stable across re-runs"; else not_ok "escaped key stable across re-runs"; fi

# --- 8. operator-set notification keys survive a rewrite ------------------
NOTIF_CONF="$WORK/notif.conf"
cp "$PACKAGED_CONF" "$NOTIF_CONF"
sed 's/^notification_telegram_chat_id: ""/notification_telegram_chat_id: "4242"/' "$NOTIF_CONF" > "$NOTIF_CONF.new" && mv "$NOTIF_CONF.new" "$NOTIF_CONF"
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
run_configure "$NOTIF_CONF"
assert_eq "notification key kept" "$(conf_yaml_value "$NOTIF_CONF" notification_telegram_chat_id)" "4242"
if service_conf_agentic_without_credential; then ok "agentic without credential flagged"; else not_ok "agentic without credential flagged"; fi

# --- 9. the daemon wrapper hands mode/provider/key to the binary ----------
STUB="$WORK/edamame_posture_stub"
cat > "$STUB" <<'EOF'
#!/bin/sh
printf 'ARGS:%s\n' "$*"
if [ "${EDAMAME_LLM_API_KEY:-}" = "$EXPECTED_KEY" ]; then echo "ENV_KEY:match"; else echo "ENV_KEY:mismatch"; fi
EOF
chmod +x "$STUB"
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="edamame"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_AGENTIC_INTERVAL="600"; CONFIG_AGENTIC_INTERVAL_SET="true"
CONFIG_LLM_API_KEY="$AWK_KEY"
run_configure "$AWK_CONF"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY EXPECTED_KEY="$AWK_KEY" EDAMAME_POSTURE_CONF="$AWK_CONF" \
    EDAMAME_POSTURE_BIN="$STUB" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode analyze --agentic-provider edamame --agentic-interval 600"*) ok "wrapper passes agentic args" ;;
    *) not_ok "wrapper passes agentic args: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"ENV_KEY:match"*) ok "wrapper exports the exact key to the daemon" ;;
    *) not_ok "wrapper exports the exact key to the daemon" ;;
esac
case "$WRAP_OUT" in
    *"k\\e"*|*"not-a-comment"*) not_ok "wrapper never prints the key" ;;
    *) ok "wrapper never prints the key" ;;
esac

# --- 10. 2.0.2: PIN in the environment, llm_model / llm_base_url, off -------
STUB2="$WORK/edamame_posture_stub2"
cat > "$STUB2" <<'EOF'
#!/bin/sh
printf 'ARGS:%s\n' "$*"
if [ "${EDAMAME_PIN:-}" = "$EXPECTED_PIN" ]; then echo "ENV_PIN:match"; else echo "ENV_PIN:mismatch"; fi
printf 'ENV_MODEL:%s\n' "${EDAMAME_LLM_MODEL:-<unset>}"
printf 'ENV_BASE_URL:%s\n' "${EDAMAME_LLM_BASE_URL:-<unset>}"
EOF
chmod +x "$STUB2"
PIN_CONF="$WORK/pin.conf"
reset_run
CONFIG_USER="runner"; CONFIG_DOMAIN="example.com"; CONFIG_PIN="424242"
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="openai"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="sk-TESTKEY"; CONFIG_LLM_MODEL="gpt-test"; CONFIG_LLM_BASE_URL="https://gw.example/v1"
run_configure "$PIN_CONF"
assert_eq "llm_model persisted" "$(conf_yaml_value "$PIN_CONF" llm_model)" "gpt-test"
assert_eq "llm_base_url persisted for openai" "$(conf_yaml_value "$PIN_CONF" llm_base_url)" "https://gw.example/v1"
assert_eq "openai key in openai slot" "$(conf_yaml_value "$PIN_CONF" openai_api_key)" "sk-TESTKEY"
reset_run
run_configure "$PIN_CONF"
assert_eq "no-arg re-run keeps llm_model" "$(conf_yaml_value "$PIN_CONF" llm_model)" "gpt-test"
assert_eq "no-arg re-run keeps llm_base_url" "$(conf_yaml_value "$PIN_CONF" llm_base_url)" "https://gw.example/v1"
assert_eq "no-arg re-run: no agentic change" "$SVC_AGENTIC_CHANGED" "false"
reset_run
CONFIG_LLM_MODEL="gpt-other"
run_configure "$PIN_CONF"
assert_eq "model change is an agentic change" "$SVC_AGENTIC_CHANGED" "true"
WRAP_OUT="$(env -u EDAMAME_PIN -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_BASE_URL EXPECTED_PIN="424242" \
    EDAMAME_POSTURE_CONF="$PIN_CONF" EDAMAME_POSTURE_BIN="$STUB2" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--pin"*|*"424242"*) not_ok "wrapper keeps the PIN off argv and out of its output: $WRAP_OUT" ;;
    *) ok "wrapper keeps the PIN off argv and out of its output" ;;
esac
case "$WRAP_OUT" in
    *"ENV_PIN:match"*) ok "wrapper hands the PIN over in EDAMAME_PIN" ;;
    *) not_ok "wrapper hands the PIN over in EDAMAME_PIN: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"--user runner --domain example.com"*) ok "wrapper still passes user and domain" ;;
    *) not_ok "wrapper still passes user and domain: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"ENV_MODEL:gpt-other"*) ok "wrapper exports llm_model" ;;
    *) not_ok "wrapper exports llm_model: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"ENV_BASE_URL:https://gw.example/v1"*) ok "wrapper exports llm_base_url for openai" ;;
    *) not_ok "wrapper exports llm_base_url for openai: $WRAP_OUT" ;;
esac

# A conf written before llm_model / llm_base_url existed (the packaged one,
# which an upgrade never rewrites): the keys read as empty, the wrapper starts
# with the provider defaults.
OLD_CONF="$WORK/old.conf"
cp "$PACKAGED_CONF" "$OLD_CONF"
assert_eq "packaged conf has no llm_model key" "$(grep -c '^llm_model:' "$OLD_CONF")" "0"
sed 's/^agentic_mode: "disabled"/agentic_mode: "analyze"/; s/^openai_api_key: ""/openai_api_key: "sk-OLD"/' "$OLD_CONF" > "$OLD_CONF.new" && mv "$OLD_CONF.new" "$OLD_CONF"
WRAP_OUT="$(env -u EDAMAME_PIN -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_BASE_URL EXPECTED_PIN="" \
    EDAMAME_POSTURE_CONF="$OLD_CONF" EDAMAME_POSTURE_BIN="$STUB2" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-provider openai"*"ENV_MODEL:<unset>"*"ENV_BASE_URL:<unset>"*) ok "missing keys fall back to defaults" ;;
    *) not_ok "missing keys fall back to defaults: $WRAP_OUT" ;;
esac
reset_run
resolve_service_conf "$OLD_CONF"
assert_eq "resolve: missing llm_model reads empty" "$SVC_LLM_MODEL" ""
assert_eq "resolve: missing llm_base_url reads empty" "$SVC_LLM_BASE_URL" ""

# agentic_mode off: passed to the daemon with no provider or credential,
# never flagged as "agentic without credential", never a reason to start one.
OFF_CONF="$WORK/off.conf"
reset_run
CONFIG_AGENTIC_MODE="off"; CONFIG_AGENTIC_MODE_SET="true"
run_configure "$OFF_CONF"
assert_eq "off persisted" "$(conf_yaml_value "$OFF_CONF" agentic_mode)" "off"
if service_conf_agentic_without_credential; then not_ok "off is not agentic-without-credential"; else ok "off is not agentic-without-credential"; fi
if agentic_requested; then not_ok "off does not request a daemon"; else ok "off does not request a daemon"; fi
WRAP_OUT="$(env -u EDAMAME_PIN EXPECTED_PIN="" EDAMAME_POSTURE_CONF="$OFF_CONF" EDAMAME_POSTURE_BIN="$STUB2" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode off"*) ok "wrapper passes --agentic-mode off" ;;
    *) not_ok "wrapper passes --agentic-mode off: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *WARNING*) not_ok "off warns about a missing credential: $WRAP_OUT" ;;
    *) ok "off needs no credential" ;;
esac

# --- 2.2.4: Amazon Bedrock: its key slot, the key's region and the model ----
STUB3="$WORK/edamame_posture_stub3"
cat > "$STUB3" <<'EOF'
#!/bin/sh
printf 'ARGS:%s\n' "$*"
if [ "${EDAMAME_LLM_API_KEY:-}" = "$EXPECTED_KEY" ]; then echo "ENV_KEY:match"; else echo "ENV_KEY:mismatch"; fi
printf 'ENV_MODEL:%s\n' "${EDAMAME_LLM_MODEL:-<unset>}"
printf 'ENV_REGION:%s\n' "${EDAMAME_LLM_REGION:-<unset>}"
printf 'ENV_BASE_URL:%s\n' "${EDAMAME_LLM_BASE_URL:-<unset>}"
EOF
chmod +x "$STUB3"
BR_CONF="$WORK/bedrock.conf"
BR_KEY='ABSKTESTBEDROCKKEY0123456789'
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="bedrock"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="$BR_KEY"
run_configure "$BR_CONF"
assert_eq "bedrock: key in bedrock slot" "$(conf_yaml_value "$BR_CONF" bedrock_api_key)" "$BR_KEY"
assert_eq "bedrock: portal slot left empty" "$(conf_yaml_value "$BR_CONF" llm_api_key)" ""
if service_conf_agentic_without_credential; then ok "bedrock without region and model has no usable credential"; else not_ok "bedrock without region and model has no usable credential"; fi
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$BR_KEY" EDAMAME_POSTURE_CONF="$BR_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode analyze"*) not_ok "bedrock without region and model starts no provider: $WRAP_OUT" ;;
    *) ok "bedrock without region and model starts no provider" ;;
esac
case "$WRAP_OUT" in
    *"set bedrock_api_key, llm_region and llm_model"*) ok "bedrock without region and model says why" ;;
    *) not_ok "bedrock without region and model says why: $WRAP_OUT" ;;
esac
reset_run
CONFIG_LLM_REGION="eu-west-1"; CONFIG_LLM_MODEL="eu.anthropic.claude-sonnet-5-5"
if service_conf_requested; then ok "a region counts as configuration"; else not_ok "a region counts as configuration"; fi
run_configure "$BR_CONF"
assert_eq "bedrock: region persisted" "$(conf_yaml_value "$BR_CONF" llm_region)" "eu-west-1"
assert_eq "bedrock: model persisted" "$(conf_yaml_value "$BR_CONF" llm_model)" "eu.anthropic.claude-sonnet-5-5"
assert_eq "bedrock: key kept by a run without it" "$(conf_yaml_value "$BR_CONF" bedrock_api_key)" "$BR_KEY"
assert_eq "bedrock: provider kept" "$(conf_yaml_value "$BR_CONF" agentic_provider)" "bedrock"
assert_eq "region change is an agentic change" "$SVC_AGENTIC_CHANGED" "true"
if service_conf_agentic_without_credential; then not_ok "bedrock with region and model has a credential"; else ok "bedrock with region and model has a credential"; fi
reset_run
run_configure "$BR_CONF"
assert_eq "no-arg re-run keeps llm_region" "$(conf_yaml_value "$BR_CONF" llm_region)" "eu-west-1"
assert_eq "no-arg re-run: no agentic change (bedrock)" "$SVC_AGENTIC_CHANGED" "false"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$BR_KEY" EDAMAME_POSTURE_CONF="$BR_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode analyze --agentic-provider bedrock"*) ok "wrapper passes --agentic-provider bedrock" ;;
    *) not_ok "wrapper passes --agentic-provider bedrock: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"ENV_KEY:match"*"ENV_MODEL:eu.anthropic.claude-sonnet-5-5"*"ENV_REGION:eu-west-1"*"ENV_BASE_URL:<unset>"*)
        ok "wrapper exports the Bedrock key, model and region, and no base URL" ;;
    *) not_ok "wrapper exports the Bedrock key, model and region, and no base URL: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"$BR_KEY"*) not_ok "wrapper never prints the Bedrock key" ;;
    *) ok "wrapper never prints the Bedrock key" ;;
esac

# --- 2.3.4: Mistral AI: its key slot, an optional model, no base URL ---------
MI_CONF="$WORK/mistral.conf"
MI_KEY='MISTRALTESTKEY0123456789abcdef'
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="mistral"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="$MI_KEY"; CONFIG_LLM_BASE_URL="https://gw.example/v1"
run_configure "$MI_CONF"
assert_eq "mistral: key in mistral slot" "$(conf_yaml_value "$MI_CONF" mistral_api_key)" "$MI_KEY"
assert_eq "mistral: portal slot left empty" "$(conf_yaml_value "$MI_CONF" llm_api_key)" ""
assert_eq "mistral: a base URL goes nowhere" "$(conf_yaml_value "$MI_CONF" llm_base_url)" ""
assert_eq "mistral: no model needed" "$(conf_yaml_value "$MI_CONF" llm_model)" ""
assert_eq "mistral: conf is 0600" "$(file_mode "$MI_CONF")" "600"
if service_conf_agentic_without_credential; then not_ok "mistral key alone is a credential"; else ok "mistral key alone is a credential"; fi
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$MI_KEY" EDAMAME_POSTURE_CONF="$MI_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode analyze --agentic-provider mistral"*) ok "wrapper passes --agentic-provider mistral" ;;
    *) not_ok "wrapper passes --agentic-provider mistral: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"ENV_KEY:match"*"ENV_MODEL:<unset>"*"ENV_REGION:<unset>"*"ENV_BASE_URL:<unset>"*)
        ok "wrapper exports the Mistral key, no model, region or base URL" ;;
    *) not_ok "wrapper exports the Mistral key, no model, region or base URL: $WRAP_OUT" ;;
esac
case "$WRAP_OUT" in
    *"$MI_KEY"*) not_ok "wrapper never prints the Mistral key" ;;
    *) ok "wrapper never prints the Mistral key" ;;
esac
reset_run
CONFIG_LLM_MODEL="mistral-small-latest"
run_configure "$MI_CONF"
assert_eq "mistral: model persisted" "$(conf_yaml_value "$MI_CONF" llm_model)" "mistral-small-latest"
assert_eq "mistral: key kept by a run without it" "$(conf_yaml_value "$MI_CONF" mistral_api_key)" "$MI_KEY"
assert_eq "mistral: provider kept" "$(conf_yaml_value "$MI_CONF" agentic_provider)" "mistral"
assert_eq "mistral: model change is an agentic change" "$SVC_AGENTIC_CHANGED" "true"
reset_run
run_configure "$MI_CONF"
assert_eq "no-arg re-run: no agentic change (mistral)" "$SVC_AGENTIC_CHANGED" "false"
reset_run
CONFIG_AGENTIC_PROVIDER="mistral"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="${MI_KEY}2"
run_configure "$MI_CONF"
assert_eq "mistral: a new key replaces the slot" "$(conf_yaml_value "$MI_CONF" mistral_api_key)" "${MI_KEY}2"
assert_eq "mistral: key change is an agentic change" "$SVC_AGENTIC_CHANGED" "true"
# A conf naming no provider: the Mistral slot is picked last, after a complete
# Bedrock slot, and llm_base_url is never exported for it.
MI_AUTO_CONF="$WORK/mistral_auto.conf"
printf 'agentic_mode: "auto"\nmistral_api_key: "%s"\nllm_model: "mistral-small-latest"\nllm_base_url: "https://gw.example/v1"\n' "$MI_KEY" > "$MI_AUTO_CONF"
chmod 600 "$MI_AUTO_CONF"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$MI_KEY" EDAMAME_POSTURE_CONF="$MI_AUTO_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-provider mistral"*"ENV_KEY:match"*"ENV_MODEL:mistral-small-latest"*"ENV_BASE_URL:<unset>"*)
        ok "wrapper picks the only filled Mistral slot, with its model and no base URL" ;;
    *) not_ok "wrapper picks the only filled Mistral slot, with its model and no base URL: $WRAP_OUT" ;;
esac
printf 'bedrock_api_key: "%s"\nllm_region: "eu-west-1"\n' "$BR_KEY" >> "$MI_AUTO_CONF"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$BR_KEY" EDAMAME_POSTURE_CONF="$MI_AUTO_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-provider bedrock"*"ENV_KEY:match"*) ok "a complete Bedrock slot comes before the Mistral one" ;;
    *) not_ok "a complete Bedrock slot comes before the Mistral one: $WRAP_OUT" ;;
esac
# Named without its key: no provider starts, and the warning names the slot.
MI_EMPTY_CONF="$WORK/mistral_empty.conf"
printf 'agentic_mode: "analyze"\nagentic_provider: "mistral"\nllm_api_key: "edm_live_OTHER"\n' > "$MI_EMPTY_CONF"
chmod 600 "$MI_EMPTY_CONF"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="" EDAMAME_POSTURE_CONF="$MI_EMPTY_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-mode analyze"*) not_ok "mistral without its key starts no provider: $WRAP_OUT" ;;
    *) ok "mistral without its key starts no provider" ;;
esac
case "$WRAP_OUT" in
    *"set mistral_api_key"*) ok "mistral without its key says why" ;;
    *) not_ok "mistral without its key says why: $WRAP_OUT" ;;
esac

# --- 2.3.4: llm_model and llm_base_url belong to the provider they were set for
SW_CONF="$WORK/switch.conf"
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="bedrock"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="$BR_KEY"; CONFIG_LLM_REGION="eu-west-1"; CONFIG_LLM_MODEL="eu.anthropic.claude-sonnet-5-5"
run_configure "$SW_CONF"
reset_run
CONFIG_AGENTIC_PROVIDER="bedrock"; CONFIG_AGENTIC_PROVIDER_SET="true"
run_configure "$SW_CONF"
assert_eq "same provider again keeps llm_model" "$(conf_yaml_value "$SW_CONF" llm_model)" "eu.anthropic.claude-sonnet-5-5"
assert_eq "same provider again clears nothing" "$SVC_LLM_OVERRIDES_CLEARED" ""
reset_run
CONFIG_AGENTIC_PROVIDER="mistral"; CONFIG_AGENTIC_PROVIDER_SET="true"; CONFIG_LLM_API_KEY="$MI_KEY"
run_configure "$SW_CONF"
assert_eq "bedrock -> mistral clears the Bedrock model" "$(conf_yaml_value "$SW_CONF" llm_model)" ""
assert_eq "bedrock -> mistral says what it cleared" "$SVC_LLM_OVERRIDES_CLEARED" "llm_model"
assert_eq "bedrock -> mistral keeps llm_region for a switch back" "$(conf_yaml_value "$SW_CONF" llm_region)" "eu-west-1"
assert_eq "bedrock -> mistral keeps the Bedrock key slot" "$(conf_yaml_value "$SW_CONF" bedrock_api_key)" "$BR_KEY"
WRAP_OUT="$(env -u EDAMAME_LLM_API_KEY -u EDAMAME_LLM_MODEL -u EDAMAME_LLM_REGION -u EDAMAME_LLM_BASE_URL \
    EXPECTED_KEY="$MI_KEY" EDAMAME_POSTURE_CONF="$SW_CONF" EDAMAME_POSTURE_BIN="$STUB3" sh "$WRAPPER" 2>&1)"
case "$WRAP_OUT" in
    *"--agentic-provider mistral"*"ENV_KEY:match"*"ENV_MODEL:<unset>"*) ok "after the switch the Mistral daemon gets no Bedrock model" ;;
    *) not_ok "after the switch the Mistral daemon gets no Bedrock model: $WRAP_OUT" ;;
esac
reset_run
CONFIG_AGENTIC_PROVIDER="bedrock"; CONFIG_AGENTIC_PROVIDER_SET="true"; CONFIG_LLM_MODEL="eu.anthropic.claude-haiku-4-5"
run_configure "$SW_CONF"
assert_eq "a model given with the switch is kept" "$(conf_yaml_value "$SW_CONF" llm_model)" "eu.anthropic.claude-haiku-4-5"
assert_eq "a model given with the switch is not reported cleared" "$SVC_LLM_OVERRIDES_CLEARED" ""
if service_conf_agentic_without_credential; then not_ok "switch back to bedrock with a model has a credential"; else ok "switch back to bedrock with a model has a credential"; fi
# An OpenAI gateway is not handed to Claude.
GW_CONF="$WORK/gateway.conf"
reset_run
CONFIG_AGENTIC_MODE="analyze"; CONFIG_AGENTIC_MODE_SET="true"
CONFIG_AGENTIC_PROVIDER="openai"; CONFIG_AGENTIC_PROVIDER_SET="true"
CONFIG_LLM_API_KEY="sk-TESTKEY"; CONFIG_LLM_MODEL="gpt-test"; CONFIG_LLM_BASE_URL="https://gw.example/v1"
run_configure "$GW_CONF"
reset_run
CONFIG_AGENTIC_PROVIDER="claude"; CONFIG_AGENTIC_PROVIDER_SET="true"; CONFIG_LLM_API_KEY="sk-ant-TESTKEY"
run_configure "$GW_CONF"
assert_eq "openai -> claude clears the OpenAI gateway" "$(conf_yaml_value "$GW_CONF" llm_base_url)" ""
assert_eq "openai -> claude clears the OpenAI model" "$(conf_yaml_value "$GW_CONF" llm_model)" ""
assert_eq "openai -> claude says what it cleared" "$SVC_LLM_OVERRIDES_CLEARED" "llm_model, llm_base_url"
reset_run
CONFIG_AGENTIC_PROVIDER="openai"; CONFIG_AGENTIC_PROVIDER_SET="true"; CONFIG_LLM_BASE_URL="https://gw2.example/v1"
run_configure "$GW_CONF"
assert_eq "a base URL given with the switch is kept" "$(conf_yaml_value "$GW_CONF" llm_base_url)" "https://gw2.example/v1"
# A run naming no provider, or none, keeps them.
reset_run
CONFIG_LLM_MODEL="gpt-other"
run_configure "$GW_CONF"
reset_run
run_configure "$GW_CONF"
assert_eq "a run naming no provider keeps llm_model" "$(conf_yaml_value "$GW_CONF" llm_model)" "gpt-other"
assert_eq "a run naming no provider keeps llm_base_url" "$(conf_yaml_value "$GW_CONF" llm_base_url)" "https://gw2.example/v1"
reset_run
CONFIG_AGENTIC_PROVIDER="none"; CONFIG_AGENTIC_PROVIDER_SET="true"
run_configure "$GW_CONF"
assert_eq "provider none keeps llm_model" "$(conf_yaml_value "$GW_CONF" llm_model)" "gpt-other"

# read_pin_file: first line, digits only; warns when group/world readable.
PIN_FILE="$WORK/pin"
printf ' 135790 \nsecond line\n' > "$PIN_FILE"; chmod 600 "$PIN_FILE"
assert_eq "pin file read" "$(read_pin_file "$PIN_FILE" 2>/dev/null)" "135790"
assert_eq "0600 pin file: no warning" "$(read_pin_file "$PIN_FILE" 2>&1 >/dev/null)" ""
chmod 644 "$PIN_FILE"
case "$(read_pin_file "$PIN_FILE" 2>&1 >/dev/null)" in
    *"accessible to other accounts"*) ok "world-readable pin file warns" ;;
    *) not_ok "world-readable pin file warns" ;;
esac
printf 'abc\n' > "$PIN_FILE"
if read_pin_file "$PIN_FILE" >/dev/null 2>&1; then not_ok "non-digit pin file rejected"; else ok "non-digit pin file rejected"; fi
if read_pin_file "$WORK/missing" >/dev/null 2>&1; then not_ok "missing pin file rejected"; else ok "missing pin file rejected"; fi

# --- 2.4.1: the agent kill switch modes -------------------------------------
# One key per trigger (off, warn, enforce). A mode a run does not give keeps
# its value; an empty or absent key passes no flag, so the stored setting
# stays; a wrong mode is refused before the binary runs; the live gate's keys
# are read as before.
KS_STUB="$WORK/edamame_posture_ks_stub"
cat > "$KS_STUB" <<'STUB'
#!/bin/sh
printf 'ARGS:%s\n' "$*"
STUB
chmod +x "$KS_STUB"
ks_wrapper() {
    env -u EDAMAME_PIN -u EDAMAME_LLM_API_KEY EDAMAME_POSTURE_CONF="$1" EDAMAME_POSTURE_BIN="$KS_STUB" sh "$WRAPPER" 2>&1
}
ks_args() {
    ks_wrapper "$1" | grep '^ARGS:'
}

for mode in off warn enforce; do
    if agent_kill_switch_mode_valid "$mode"; then ok "kill switch: $mode is a mode"; else not_ok "kill switch: $mode is a mode"; fi
done
for mode in "" on true Enforce "warn enforce"; do
    if agent_kill_switch_mode_valid "$mode"; then not_ok "kill switch: [$mode] is not a mode"; else ok "kill switch: [$mode] is not a mode"; fi
done

KS_CONF="$WORK/kill_switch.conf"
cp "$PACKAGED_CONF" "$KS_CONF"
assert_eq "kill switch: the packaged conf sets no policy mode" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_policy)" ""
assert_eq "kill switch: the packaged conf sets no attacks mode" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_attacks)" ""
case "$(ks_args "$KS_CONF")" in
    *agent-kill-switch*) not_ok "kill switch: the packaged conf passes no flag: $(ks_args "$KS_CONF")" ;;
    ARGS:*) ok "kill switch: the packaged conf passes no flag" ;;
    *) not_ok "kill switch: the wrapper starts the binary with the packaged conf: $(ks_wrapper "$KS_CONF")" ;;
esac

# The policy mode alone.
reset_run
if agent_kill_switch_requested; then not_ok "kill switch: a run without the options asks nothing"; else ok "kill switch: a run without the options asks nothing"; fi
CONFIG_AGENT_KILL_SWITCH_POLICY="enforce"
if agent_kill_switch_requested; then ok "kill switch: one option is a request"; else not_ok "kill switch: one option is a request"; fi
if service_conf_requested; then ok "kill switch: a mode counts as configuration"; else not_ok "kill switch: a mode counts as configuration"; fi
run_configure "$KS_CONF"
assert_eq "kill switch: policy mode written" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_policy)" "enforce"
assert_eq "kill switch: attacks mode left unset" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_attacks)" ""
assert_eq "kill switch: a new mode restarts the service" "$SVC_AGENTIC_CHANGED" "true"
assert_eq "kill switch: single policy entry" "$(grep -c '^agent_kill_switch_policy:' "$KS_CONF")" "1"
assert_eq "kill switch: single attacks entry" "$(grep -c '^agent_kill_switch_attacks:' "$KS_CONF")" "1"
assert_eq "kill switch: the agentic mode is not touched" "$(conf_yaml_value "$KS_CONF" agentic_mode)" "disabled"
assert_eq "kill switch: the live gate is not touched" "$(conf_yaml_value "$KS_CONF" cancel_on_violation)" "false"
case "$(ks_args "$KS_CONF")" in
    *"--agent-kill-switch-attacks"*) not_ok "kill switch: only the policy flag is passed: $(ks_args "$KS_CONF")" ;;
    *"--agent-kill-switch-policy enforce"*) ok "kill switch: only the policy flag is passed" ;;
    *) not_ok "kill switch: only the policy flag is passed: $(ks_wrapper "$KS_CONF")" ;;
esac

# A run without the options keeps the mode and restarts nothing.
reset_run
run_configure "$KS_CONF"
assert_eq "kill switch: a run without the options keeps the policy mode" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_policy)" "enforce"
assert_eq "kill switch: a run without the options changes nothing" "$SVC_AGENTIC_CHANGED" "false"
assert_eq "kill switch: a run without the options leaves the conf untouched" "$CONF_CHANGED" "false"

# The attacks mode alone: the policy mode stays; the live gate's options
# combine with both.
reset_run
CONFIG_AGENT_KILL_SWITCH_ATTACKS="warn"
CONFIG_NETWORK_SET="true"; CONFIG_CANCEL_ON_VIOLATION="true"; CONFIG_FAIL_ON_FINDINGS="true"
run_configure "$KS_CONF"
assert_eq "kill switch: attacks mode written" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_attacks)" "warn"
assert_eq "kill switch: policy mode kept" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_policy)" "enforce"
KS_ARGS="$(ks_args "$KS_CONF")"
case "$KS_ARGS" in
    *"--agent-kill-switch-policy enforce --agent-kill-switch-attacks warn"*) ok "kill switch: both flags are passed" ;;
    *) not_ok "kill switch: both flags are passed: $KS_ARGS" ;;
esac
case "$KS_ARGS" in
    *"--fail-on-findings --cancel-on-violation"*) ok "kill switch: the live gate's flags are passed beside it" ;;
    *) not_ok "kill switch: the live gate's flags are passed beside it: $KS_ARGS" ;;
esac

# off is a mode like the others: written and passed.
reset_run
CONFIG_AGENT_KILL_SWITCH_POLICY="off"
run_configure "$KS_CONF"
assert_eq "kill switch: off is written" "$(conf_yaml_value "$KS_CONF" agent_kill_switch_policy)" "off"
assert_eq "kill switch: off is a change" "$SVC_AGENTIC_CHANGED" "true"
case "$(ks_args "$KS_CONF")" in
    *"--agent-kill-switch-policy off --agent-kill-switch-attacks warn"*) ok "kill switch: off is passed" ;;
    *) not_ok "kill switch: off is passed: $(ks_args "$KS_CONF")" ;;
esac

# A conf written before the keys existed: nothing is passed, nothing changes.
KS_OLD_CONF="$WORK/kill_switch_old.conf"
printf '%s\n' 'start_capture: "true"' 'cancel_on_violation: "true"' 'agentic_mode: "disabled"' > "$KS_OLD_CONF"
KS_ARGS="$(ks_args "$KS_OLD_CONF")"
case "$KS_ARGS" in
    *agent-kill-switch*) not_ok "kill switch: a conf without the keys passes no flag: $KS_ARGS" ;;
    *"--packet-capture --cancel-on-violation"*) ok "kill switch: a conf without the keys passes no flag" ;;
    *) not_ok "kill switch: a conf without the keys starts as before: $(ks_wrapper "$KS_OLD_CONF")" ;;
esac
reset_run
resolve_service_conf "$KS_OLD_CONF"
assert_eq "kill switch: a conf without the keys resolves no policy mode" "$SVC_AGENT_KILL_SWITCH_POLICY" ""
assert_eq "kill switch: a conf without the keys resolves no attacks mode" "$SVC_AGENT_KILL_SWITCH_ATTACKS" ""
assert_eq "kill switch: a conf without the keys is no change" "$SVC_AGENTIC_CHANGED" "false"

# A run that never asks for the kill switch writes none of its keys: the conf
# stays what the installer wrote before they existed, so a re-run on such a
# host rewrites nothing and the conf's modification time does not move.
KS_PLAIN_CONF="$WORK/kill_switch_plain.conf"
cp "$KS_OLD_CONF" "$KS_PLAIN_CONF"
reset_run
CONFIG_NETWORK_SET="true"; CONFIG_START_CAPTURE="true"; CONFIG_CANCEL_ON_VIOLATION="true"
run_configure "$KS_PLAIN_CONF"
assert_eq "kill switch: a run without a mode writes no kill switch line" "$(grep -ci 'kill.switch' "$KS_PLAIN_CONF")" "0"
cp "$KS_PLAIN_CONF" "$WORK/kill_switch_plain.before"
touch -t 202001010000 "$KS_PLAIN_CONF"
KS_PLAIN_MTIME="$(file_mtime "$KS_PLAIN_CONF")"
run_configure "$KS_PLAIN_CONF"
assert_eq "kill switch: the same run again leaves the conf untouched" "$CONF_CHANGED" "false"
assert_eq "kill switch: the same run again does not move the conf's time" "$(file_mtime "$KS_PLAIN_CONF")" "$KS_PLAIN_MTIME"
# Keys left empty in the conf (the packaged template) are not a mode either.
cp "$PACKAGED_CONF" "$WORK/kill_switch_template.conf"
run_configure "$WORK/kill_switch_template.conf"
assert_eq "kill switch: empty keys in the conf are not written back" "$(grep -c '^agent_kill_switch_' "$WORK/kill_switch_template.conf")" "0"
if cmp -s "$WORK/kill_switch_template.conf" "$WORK/kill_switch_plain.before"; then
    ok "kill switch: with or without empty keys before, the conf written is the same"
else
    not_ok "kill switch: with or without empty keys before, the conf written is the same"
fi
# Once a mode is set the two keys are written, once each, and a later run
# without the options keeps them.
CONFIG_AGENT_KILL_SWITCH_ATTACKS="warn"
run_configure "$KS_PLAIN_CONF"
assert_eq "kill switch: a mode writes the two keys" "$(grep -c '^agent_kill_switch_' "$KS_PLAIN_CONF")" "2"
assert_eq "kill switch: the mode is written" "$(conf_yaml_value "$KS_PLAIN_CONF" agent_kill_switch_attacks)" "warn"
CONFIG_AGENT_KILL_SWITCH_ATTACKS=""
run_configure "$KS_PLAIN_CONF"
assert_eq "kill switch: a later run without the option keeps the mode" "$(conf_yaml_value "$KS_PLAIN_CONF" agent_kill_switch_attacks)" "warn"
assert_eq "kill switch: a later run without the option leaves the conf untouched" "$CONF_CHANGED" "false"
# Everything but the kill switch block is the same with and without a mode.
if diff "$WORK/kill_switch_plain.before" "$KS_PLAIN_CONF" | grep '^[<>]' | grep -v '^> #' | grep -v '^> agent_kill_switch_' | grep -qv '^> $'; then
    not_ok "kill switch: a mode adds its block and changes no other line"
else
    ok "kill switch: a mode adds its block and changes no other line"
fi

# Letter case and blanks in a hand-written conf do not count; a wrong mode
# is refused before the binary runs.
KS_HAND_CONF="$WORK/kill_switch_hand.conf"
printf '%s\n' 'agent_kill_switch_policy: " Enforce "' 'agent_kill_switch_attacks: WARN # report only' > "$KS_HAND_CONF"
case "$(ks_args "$KS_HAND_CONF")" in
    *"--agent-kill-switch-policy enforce --agent-kill-switch-attacks warn"*) ok "kill switch: a hand-written mode is read without its case and blanks" ;;
    *) not_ok "kill switch: a hand-written mode is read without its case and blanks: $(ks_wrapper "$KS_HAND_CONF")" ;;
esac
# The policy trigger alone takes a quarantine, case and blanks aside too.
printf '%s\n' 'agent_kill_switch_policy: " Quarantine "' 'agent_kill_switch_attacks: "enforce"' > "$KS_HAND_CONF"
case "$(ks_args "$KS_HAND_CONF")" in
    *"--agent-kill-switch-policy quarantine --agent-kill-switch-attacks enforce"*) ok "kill switch: a quarantine is passed for the policy trigger" ;;
    *) not_ok "kill switch: a quarantine is passed for the policy trigger: $(ks_wrapper "$KS_HAND_CONF")" ;;
esac
for wrong in 'agent_kill_switch_policy: "true"' 'agent_kill_switch_attacks: "block"' 'agent_kill_switch_attacks: "quarantine"'; do
    printf '%s\n' "$wrong" > "$KS_HAND_CONF"
    KS_OUT="$(ks_wrapper "$KS_HAND_CONF")"; KS_RC=$?
    assert_eq "kill switch: [$wrong] stops the wrapper" "$KS_RC" "1"
    case "$KS_OUT" in
        *ARGS:*) not_ok "kill switch: [$wrong] never reaches the binary: $KS_OUT" ;;
        *"agent_kill_switch_policy "*"is not one of off, warn, enforce, quarantine"*) ok "kill switch: [$wrong] is refused with the modes of its trigger" ;;
        *"agent_kill_switch_attacks "*"is not one of off, warn, enforce") ok "kill switch: [$wrong] is refused with the modes of its trigger" ;;
        *) not_ok "kill switch: [$wrong] is refused with the modes of its trigger: $KS_OUT" ;;
    esac
done

# A binary without the flags is told apart, so the installer never starts
# one in the background with a flag it refuses.
cat > "$WORK/posture_no_kill_switch" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture background-start-disconnected [OPTIONS]" "      --cancel-on-violation"
STUB
cat > "$WORK/posture_kill_switch" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture background-start-disconnected [OPTIONS]" "      --cancel-on-violation" "      --agent-kill-switch-policy <MODE>" "      --agent-kill-switch-attacks <MODE>"
STUB
chmod +x "$WORK/posture_no_kill_switch" "$WORK/posture_kill_switch"
if binary_has_agent_kill_switch "$WORK/posture_no_kill_switch"; then
    not_ok "kill switch: a binary without the flags is told apart"
else
    ok "kill switch: a binary without the flags is told apart"
fi
if binary_has_agent_kill_switch "$WORK/posture_kill_switch"; then
    ok "kill switch: a binary with the flags is recognized"
else
    not_ok "kill switch: a binary with the flags is recognized"
fi
# A quarantine needs a binary that has it (2.4.2 or later): the installer
# asks before it writes the mode into the service configuration, because a
# 2.4.1 service refuses the mode and does not start.
cat > "$WORK/posture_2_4_1" <<'STUB'
#!/bin/sh
[ "$1" = "agent-quarantine-release-all" ] && { echo "error: unrecognized subcommand" >&2; exit 2; }
exit 0
STUB
cat > "$WORK/posture_2_4_2" <<'STUB'
#!/bin/sh
[ "$1 $2" = "agent-quarantine-release-all --help" ] || exit 2
STUB
chmod +x "$WORK/posture_2_4_1" "$WORK/posture_2_4_2"
KS_SAVED_POLICY="$CONFIG_AGENT_KILL_SWITCH_POLICY"
CONFIG_AGENT_KILL_SWITCH_POLICY="quarantine"
if agent_quarantine_supported "$WORK/posture_2_4_1"; then not_ok "quarantine: a binary without it is told apart"; else ok "quarantine: a binary without it is told apart"; fi
if agent_quarantine_supported "$WORK/posture_2_4_2"; then ok "quarantine: a binary with it is recognized"; else not_ok "quarantine: a binary with it is recognized"; fi
for mode in "" off warn enforce; do
    CONFIG_AGENT_KILL_SWITCH_POLICY="$mode"
    if agent_quarantine_supported "$WORK/posture_2_4_1"; then ok "quarantine: [$mode] asks nothing of the binary"; else not_ok "quarantine: [$mode] asks nothing of the binary"; fi
done
CONFIG_AGENT_KILL_SWITCH_POLICY="$KS_SAVED_POLICY"
if agent_kill_switch_policy_mode_valid quarantine; then ok "quarantine: a mode of the policy trigger"; else not_ok "quarantine: a mode of the policy trigger"; fi
if agent_kill_switch_mode_valid quarantine; then not_ok "quarantine: not a mode of the attack trigger"; else ok "quarantine: not a mode of the attack trigger"; fi
for mode in on lock Quarantine ""; do
    if agent_kill_switch_policy_mode_valid "$mode"; then not_ok "quarantine: [$mode] is not a mode"; else ok "quarantine: [$mode] is not a mode"; fi
done
Q_CHECK_LINE="$(grep -n '^if ! agent_quarantine_supported "\$RESOLVED_BINARY_PATH"; then' "$INSTALL_SH" | cut -d: -f1)"
Q_WRITE_LINE="$(grep -n '^    configure_service$' "$INSTALL_SH" | cut -d: -f1)"
if [ -n "$Q_CHECK_LINE" ] && [ -n "$Q_WRITE_LINE" ] && [ "$Q_CHECK_LINE" -lt "$Q_WRITE_LINE" ]; then ok "quarantine: the binary is checked before the mode is written"; else not_ok "quarantine: the binary is checked before the mode is written ([$Q_CHECK_LINE] [$Q_WRITE_LINE])"; fi

# Removing the package ends every quarantine, and so does going back to a
# version that knows nothing of one (before 2.4.2). An upgrade does not, or
# the agent would be free until the new version runs.
PRERM="$(dirname "$INSTALL_SH")/debian/prerm"
mkdir -p "$WORK/prerm_bin"
cat > "$WORK/prerm_bin/edamame_posture" <<STUB
#!/bin/sh
echo "\$*" >> "$WORK/prerm.calls"
exit 1
STUB
printf '#!/bin/sh\nexit 0\n' > "$WORK/prerm_bin/systemctl"
# The host's own dpkg compares the versions where there is one.
if ! command -v dpkg >/dev/null 2>&1; then
    cat > "$WORK/prerm_bin/dpkg" <<'STUB'
#!/bin/sh
# --compare-versions A lt B
[ "$2" != "$4" ] && [ "$(printf '%s\n%s\n' "$2" "$4" | sort -V | sed -n 1p)" = "$2" ]
STUB
    chmod +x "$WORK/prerm_bin/dpkg"
fi
chmod +x "$WORK/prerm_bin/edamame_posture" "$WORK/prerm_bin/systemctl"
sed "s#/usr/bin/edamame_posture#$WORK/prerm_bin/edamame_posture#g; s#/etc/edamame_posture.conf#$WORK/prerm.conf#g" "$PRERM" > "$WORK/prerm"
for action in upgrade deconfigure failed-upgrade; do
    : > "$WORK/prerm.calls"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" "$action" 2.4.3
    assert_eq "quarantine: prerm $action releases nothing" "$(cat "$WORK/prerm.calls")" ""
done
for version in 2.4.2 2.4.2-1 2.10.0 ""; do
    : > "$WORK/prerm.calls"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" upgrade "$version"
    assert_eq "quarantine: prerm upgrade to [$version] releases nothing" "$(cat "$WORK/prerm.calls")" ""
done
for version in 2.4.1 2.4.1-1 2.3.9; do
    : > "$WORK/prerm.calls"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" upgrade "$version"
    assert_eq "quarantine: prerm back to $version goes on when the release fails" "$?" "0"
    assert_eq "quarantine: prerm back to $version releases every quarantine" "$(cat "$WORK/prerm.calls")" "agent-quarantine-release-all"
done
# A version before 2.4.2 does not start with the mode: it becomes enforce, and
# nothing else of the conf changes.
for line in 'agent_kill_switch_policy: "quarantine"' 'agent_kill_switch_policy: " Quarantine "  # ours' 'agent_kill_switch_policy: QUARANTINE'; do
    printf '%s\n' '# agent_kill_switch_policy: "quarantine"' "$line" 'agent_kill_switch_attacks: "warn"' 'llm_api_key: "a/b&c\d"' > "$WORK/prerm.real.conf"
    chmod 600 "$WORK/prerm.real.conf"
    ln -sf "$WORK/prerm.real.conf" "$WORK/prerm.conf"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" upgrade 2.4.2 >/dev/null
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" remove >/dev/null
    assert_eq "quarantine: [$line] stays through an upgrade and a removal" "$(sed -n 2p "$WORK/prerm.real.conf")" "$line"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" upgrade 2.4.1 >/dev/null
    assert_eq "quarantine: [$line] is enforce before an older version" "$(cat "$WORK/prerm.real.conf")" "$(printf '%s\n' '# agent_kill_switch_policy: "quarantine"' 'agent_kill_switch_policy: "enforce"' 'agent_kill_switch_attacks: "warn"' 'llm_api_key: "a/b&c\d"')"
    assert_eq "quarantine: the conf keeps its mode" "$(ls -l "$WORK/prerm.real.conf" | cut -c1-10)" "-rw-------"
    if [ -L "$WORK/prerm.conf" ]; then ok "quarantine: a linked conf stays a link"; else not_ok "quarantine: a linked conf stays a link"; fi
done
for line in 'agent_kill_switch_policy: "enforce"' 'agent_kill_switch_policy: ""' 'agent_kill_switch_policy: "quarantined"'; do
    printf '%s\n' "$line" > "$WORK/prerm.real.conf"
    PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" upgrade 2.4.1 >/dev/null
    assert_eq "quarantine: [$line] is left as it is" "$(cat "$WORK/prerm.real.conf")" "$line"
done
assert_eq "quarantine: nothing is left beside the conf" "$(find "$WORK" -name 'prerm.real.conf.*' | wc -l | tr -d ' ')" "0"
rm -f "$WORK/prerm.conf" "$WORK/prerm.real.conf"
: > "$WORK/prerm.calls"
PATH="$WORK/prerm_bin:$PATH" sh "$WORK/prerm" remove
assert_eq "quarantine: prerm remove goes on when the release fails" "$?" "0"
assert_eq "quarantine: prerm remove releases every quarantine" "$(cat "$WORK/prerm.calls")" "agent-quarantine-release-all"

# A purge removes what the service kept in root's home; the installer's own
# purge of a package that did not install does not, and neither does a removal.
POSTRM="$(dirname "$INSTALL_SH")/debian/postrm"
mkdir -p "$WORK/postrm_bin" "$WORK/roothome"
printf '#!/bin/sh\necho "root:x:0:0:root:%s:/bin/sh"\n' "$WORK/roothome" > "$WORK/postrm_bin/getent"
chmod +x "$WORK/postrm_bin/getent"
sed "s#/etc/edamame_posture.conf#$WORK/postrm.conf#g; s#/var/lib/edamame_posture#$WORK/postrm.lib#g" "$POSTRM" > "$WORK/postrm"
postrm_state() {
    mkdir -p "$WORK/roothome/.edamame/secrets" "$WORK/roothome/.edamame/agent-quarantine" "$WORK/postrm.lib"
    : > "$WORK/roothome/.edamame/secrets/llm"
    : > "$WORK/roothome/.edamame/core.json"
    : > "$WORK/postrm.conf"
}
for action in remove upgrade abort-install; do
    postrm_state
    PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" "$action"
    assert_eq "purge: postrm $action keeps the state and the conf" \
        "$(ls "$WORK/roothome/.edamame/secrets/llm" "$WORK/postrm.conf" "$WORK/postrm.lib" >/dev/null 2>&1; echo $?)" "0"
done
EDAMAME_PURGE_KEEPS_STATE=yes PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" purge
assert_eq "purge: the installer's own purge keeps the state" \
    "$(ls "$WORK/roothome/.edamame/secrets/llm" >/dev/null 2>&1; echo $?)" "0"
if [ -e "$WORK/postrm.conf" ]; then not_ok "purge: the conf goes"; else ok "purge: the conf goes"; fi
assert_eq "purge: the installer tells both of its purges to keep the state" \
    "$(grep -A1 -E '^    \$SUDO env EDAMAME_PURGE_KEEPS_STATE=yes \\$' "$INSTALL_SH" | grep -cE -- '--purge')" "2"
assert_eq "purge: the installer has no other purge" "$(grep -vE '^[[:space:]]*#' "$INSTALL_SH" | grep -cE -- '--purge')" "2"
PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" purge
assert_eq "purge: the credentials, the settings and the working folder go" \
    "$(ls -d "$WORK/roothome/.edamame" "$WORK/postrm.lib" 2>/dev/null)" ""
postrm_state
: > "$WORK/roothome/.edamame/agent-quarantine/ledger.json"
PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" purge > "$WORK/postrm.out"
assert_eq "purge: the record of a program still locked stays, alone" "$(ls -A "$WORK/roothome/.edamame")" "agent-quarantine"
assert_eq "purge: it is said" "$(grep -c 'still locked' "$WORK/postrm.out")" "1"
rm -rf "$WORK/roothome/.edamame"
mkdir -p "$WORK/elsewhere"
: > "$WORK/elsewhere/kept"
ln -s "$WORK/elsewhere" "$WORK/roothome/.edamame"
PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" purge
assert_eq "purge: a link in its place is not followed" "$(ls "$WORK/elsewhere")" "kept"
rm -f "$WORK/roothome/.edamame"
PATH="$WORK/postrm_bin:$PATH" sh "$WORK/postrm" purge
assert_eq "purge: nothing to remove is no failure" "$?" "0"

# The flags reach a command line only in the direct start, and that start
# checks the binary first.
KS_DIRECT="$(grep -cE 'set -- "\$@" --agent-kill-switch-(policy|attacks) "\$CONFIG_AGENT_KILL_SWITCH_' "$INSTALL_SH")"
assert_eq "kill switch: the installer passes each flag to the daemon it starts" "$KS_DIRECT" "2"
KS_GUARD="$(grep -cE '^[[:space:]]+if ! binary_has_agent_kill_switch "\$RESOLVED_BINARY_PATH"; then' "$INSTALL_SH")"
assert_eq "kill switch: the direct start checks the binary first" "$KS_GUARD" "1"

# --- 10b. the AI details shared with the Hub ------------------------------
for list in none agents folders agents,mcp,programs,folders,secrets,findings; do
    if ai_details_valid "$list"; then ok "ai details: [$list] is taken"; else not_ok "ai details: [$list] is taken"; fi
done
for list in "" all agents,folder "agents,," ",agents" none,agents 'agents;id' '*'; do
    if ai_details_valid "$list"; then not_ok "ai details: [$list] is refused"; else ok "ai details: [$list] is refused"; fi
done

AI_CONF="$WORK/ai_details.conf"
cp "$PACKAGED_CONF" "$AI_CONF"
case "$(ks_args "$AI_CONF")" in
    *export-ai-details*) not_ok "ai details: the packaged conf passes no flag: $(ks_args "$AI_CONF")" ;;
    ARGS:*) ok "ai details: the packaged conf passes no flag" ;;
    *) not_ok "ai details: the wrapper starts the binary with the packaged conf: $(ks_wrapper "$AI_CONF")" ;;
esac
reset_run
run_configure "$AI_CONF"
assert_eq "ai details: a run without the option writes no key" "$(grep -c '^export_ai_details:' "$AI_CONF")" "0"
assert_eq "ai details: a run without the option changes nothing" "$SVC_AGENTIC_CHANGED" "false"
CONFIG_EXPORT_AI_DETAILS="agents,folders"
if service_conf_requested; then ok "ai details: the option counts as configuration"; else not_ok "ai details: the option counts as configuration"; fi
run_configure "$AI_CONF"
assert_eq "ai details: the list is written" "$(conf_yaml_value "$AI_CONF" export_ai_details)" "agents,folders"
assert_eq "ai details: a new list restarts the service" "$SVC_AGENTIC_CHANGED" "true"
case "$(ks_args "$AI_CONF")" in
    *"--export-ai-details agents,folders"*) ok "ai details: the service passes the list" ;;
    *) not_ok "ai details: the service passes the list: $(ks_wrapper "$AI_CONF")" ;;
esac
reset_run
run_configure "$AI_CONF"
assert_eq "ai details: a run without the option keeps the list" "$(conf_yaml_value "$AI_CONF" export_ai_details)" "agents,folders"
assert_eq "ai details: a run without the option leaves the conf untouched" "$CONF_CHANGED" "false"
CONFIG_EXPORT_AI_DETAILS="none"
run_configure "$AI_CONF"
assert_eq "ai details: none removes the key" "$(grep -c '^export_ai_details:' "$AI_CONF")" "0"
assert_eq "ai details: none is a change" "$SVC_AGENTIC_CHANGED" "true"
run_configure "$AI_CONF"
assert_eq "ai details: none again changes nothing" "$SVC_AGENTIC_CHANGED" "false"

printf '%s\n' 'export_ai_details: " Agents, MCP "  # ours' > "$AI_CONF"
case "$(ks_args "$AI_CONF")" in
    *"--export-ai-details agents,mcp") ok "ai details: a hand-written list is read without its case and blanks" ;;
    *) not_ok "ai details: a hand-written list is read without its case and blanks: $(ks_wrapper "$AI_CONF")" ;;
esac
for wrong in folder "agents,all" "agents folders"; do
    printf 'export_ai_details: "%s"\n' "$wrong" > "$AI_CONF"
    AI_OUT="$(ks_wrapper "$AI_CONF")"
    case "$AI_OUT" in
        *ARGS:*) not_ok "ai details: [$wrong] is refused before the binary runs: $AI_OUT" ;;
        *"is not one of agents, mcp, programs, folders, secrets, findings"*) ok "ai details: [$wrong] is refused before the binary runs" ;;
        *) not_ok "ai details: [$wrong] is refused with the names it takes: $AI_OUT" ;;
    esac
done

if binary_has_ai_details "$WORK/posture_kill_switch"; then
    not_ok "ai details: a binary without the flag is told apart"
else
    ok "ai details: a binary without the flag is told apart"
fi
cat > "$WORK/posture_ai_details" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture background-start-disconnected [OPTIONS]" "      --export-ai-details <CATEGORIES>"
STUB
chmod +x "$WORK/posture_ai_details"
if binary_has_ai_details "$WORK/posture_ai_details"; then
    ok "ai details: a binary with the flag is recognized"
else
    not_ok "ai details: a binary with the flag is recognized"
fi
assert_eq "ai details: the installer passes the list to the daemon it starts" "$(grep -cE 'set -- "\$@" --export-ai-details "\$CONFIG_EXPORT_AI_DETAILS"' "$INSTALL_SH")" "1"
assert_eq "ai details: the direct start checks the binary first" "$(grep -cE '^[[:space:]]+if ! binary_has_ai_details "\$RESOLVED_BINARY_PATH"; then' "$INSTALL_SH")" "1"

# --- 10c. who names the network addresses ---------------------------------
for who in public system none; do
    if name_lookup_valid "$who"; then ok "name lookup: [$who] is taken"; else not_ok "name lookup: [$who] is taken"; fi
done
for who in "" off quad9 "public,system" 'none;id' '*'; do
    if name_lookup_valid "$who"; then not_ok "name lookup: [$who] is refused"; else ok "name lookup: [$who] is refused"; fi
done

NL_CONF="$WORK/name_lookup.conf"
cp "$PACKAGED_CONF" "$NL_CONF"
case "$(ks_args "$NL_CONF")" in
    *name-lookup*) not_ok "name lookup: the packaged conf passes no flag: $(ks_args "$NL_CONF")" ;;
    ARGS:*) ok "name lookup: the packaged conf passes no flag" ;;
    *) not_ok "name lookup: the wrapper starts the binary with the packaged conf: $(ks_wrapper "$NL_CONF")" ;;
esac
reset_run
run_configure "$NL_CONF"
assert_eq "name lookup: a run without the option writes no key" "$(grep -c '^name_lookup:' "$NL_CONF")" "0"
assert_eq "name lookup: a run without the option changes nothing" "$SVC_AGENTIC_CHANGED" "false"
CONFIG_NAME_LOOKUP="none"
if service_conf_requested; then ok "name lookup: the option counts as configuration"; else not_ok "name lookup: the option counts as configuration"; fi
run_configure "$NL_CONF"
assert_eq "name lookup: none is a value, and written" "$(conf_yaml_value "$NL_CONF" name_lookup)" "none"
assert_eq "name lookup: a new value restarts the service" "$SVC_AGENTIC_CHANGED" "true"
case "$(ks_args "$NL_CONF")" in
    *"--name-lookup none"*) ok "name lookup: the service passes the value" ;;
    *) not_ok "name lookup: the service passes the value: $(ks_wrapper "$NL_CONF")" ;;
esac
reset_run
run_configure "$NL_CONF"
assert_eq "name lookup: a run without the option keeps the value" "$(conf_yaml_value "$NL_CONF" name_lookup)" "none"
assert_eq "name lookup: a run without the option leaves the conf untouched" "$CONF_CHANGED" "false"

printf '%s\n' 'name_lookup: " System "  # ours' > "$NL_CONF"
case "$(ks_args "$NL_CONF")" in
    *"--name-lookup system") ok "name lookup: a hand-written value is read without its case and blanks" ;;
    *) not_ok "name lookup: a hand-written value is read without its case and blanks: $(ks_wrapper "$NL_CONF")" ;;
esac
printf '%s\n' 'name_lookup: "off"' > "$NL_CONF"
NL_OUT="$(ks_wrapper "$NL_CONF")"
case "$NL_OUT" in
    *ARGS:*) not_ok "name lookup: another value is refused before the binary runs: $NL_OUT" ;;
    *"is not one of public, system, none"*) ok "name lookup: another value is refused before the binary runs" ;;
    *) not_ok "name lookup: another value is refused with the values it takes: $NL_OUT" ;;
esac

if binary_has_name_lookup "$WORK/posture_ai_details"; then
    not_ok "name lookup: a binary without the flag is told apart"
else
    ok "name lookup: a binary without the flag is told apart"
fi
cat > "$WORK/posture_name_lookup" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture background-start-disconnected [OPTIONS]" "      --name-lookup <WHO>"
STUB
chmod +x "$WORK/posture_name_lookup"
if binary_has_name_lookup "$WORK/posture_name_lookup"; then
    ok "name lookup: a binary with the flag is recognized"
else
    not_ok "name lookup: a binary with the flag is recognized"
fi
assert_eq "name lookup: the installer passes the value to the daemon it starts" "$(grep -cE 'set -- "\$@" --name-lookup "\$CONFIG_NAME_LOOKUP"' "$INSTALL_SH")" "1"
assert_eq "name lookup: the direct start checks the binary first" "$(grep -cE '^[[:space:]]+if ! binary_has_name_lookup "\$RESOLVED_BINARY_PATH"; then' "$INSTALL_SH")" "1"

# --- 10d. usage statistics and crash reports turned off --------------------
for said in on On " true " yes 1; do
    assert_eq "reports: [$said] is on" "$(on_or_off "$said")" "on"
done
for said in off OFF " false " no 0; do
    assert_eq "reports: [$said] is off" "$(on_or_off "$said")" "off"
done
for said in "" of never 'off;id' '*' 2; do
    if on_or_off "$said" >/dev/null; then not_ok "reports: [$said] is refused"; else ok "reports: [$said] is refused"; fi
done

RO_CONF="$WORK/reports.conf"
cp "$PACKAGED_CONF" "$RO_CONF"
case "$(ks_args "$RO_CONF")" in
    *--no-*) not_ok "reports: the packaged conf passes no flag: $(ks_args "$RO_CONF")" ;;
    ARGS:*) ok "reports: the packaged conf passes no flag" ;;
    *) not_ok "reports: the wrapper starts the binary with the packaged conf: $(ks_wrapper "$RO_CONF")" ;;
esac
reset_run
run_configure "$RO_CONF"
assert_eq "reports: a run without the options writes no key" "$(grep -cE '^(usage_statistics|crash_reports):' "$RO_CONF")" "0"
assert_eq "reports: a run without the options changes nothing" "$SVC_AGENTIC_CHANGED" "false"
CONFIG_USAGE_STATISTICS="off"
if service_conf_requested; then ok "reports: --no-usage-statistics counts as configuration"; else not_ok "reports: --no-usage-statistics counts as configuration"; fi
run_configure "$RO_CONF"
assert_eq "reports: usage statistics off is written" "$(conf_yaml_value "$RO_CONF" usage_statistics)" "off"
assert_eq "reports: the crash reports stay not set" "$(conf_yaml_value "$RO_CONF" crash_reports)" ""
assert_eq "reports: a new value restarts the service" "$SVC_AGENTIC_CHANGED" "true"
case "$(ks_args "$RO_CONF")" in
    *--no-crash-reports*) not_ok "reports: the service passes one flag: $(ks_args "$RO_CONF")" ;;
    *--no-usage-statistics*) ok "reports: the service passes one flag" ;;
    *) not_ok "reports: the service passes one flag: $(ks_wrapper "$RO_CONF")" ;;
esac
reset_run
CONFIG_CRASH_REPORTS="off"
if service_conf_requested; then ok "reports: --no-crash-reports counts as configuration"; else not_ok "reports: --no-crash-reports counts as configuration"; fi
run_configure "$RO_CONF"
assert_eq "reports: crash reports off is written" "$(conf_yaml_value "$RO_CONF" crash_reports)" "off"
assert_eq "reports: a run with one option keeps the other" "$(conf_yaml_value "$RO_CONF" usage_statistics)" "off"
case "$(ks_args "$RO_CONF")" in
    *"--no-usage-statistics --no-crash-reports"*) ok "reports: the service passes both flags" ;;
    *) not_ok "reports: the service passes both flags: $(ks_wrapper "$RO_CONF")" ;;
esac
reset_run
run_configure "$RO_CONF"
assert_eq "reports: an upgrade without the options keeps both off" \
    "$(conf_yaml_value "$RO_CONF" usage_statistics) $(conf_yaml_value "$RO_CONF" crash_reports)" "off off"
assert_eq "reports: an upgrade without the options leaves the conf untouched" "$CONF_CHANGED" "false"
CONFIG_USAGE_STATISTICS="on"
run_configure "$RO_CONF"
case "$(ks_args "$RO_CONF")" in
    *--no-usage-statistics*) not_ok "reports: on passes no flag: $(ks_args "$RO_CONF")" ;;
    *--no-crash-reports*) ok "reports: on passes no flag" ;;
    *) not_ok "reports: on passes no flag: $(ks_wrapper "$RO_CONF")" ;;
esac

printf '%s\n' 'usage_statistics: " Off "  # ours' 'crash_reports: No' > "$RO_CONF"
case "$(ks_args "$RO_CONF")" in
    *"--no-usage-statistics --no-crash-reports") ok "reports: hand-written values are read without their case and blanks" ;;
    *) not_ok "reports: hand-written values are read without their case and blanks: $(ks_wrapper "$RO_CONF")" ;;
esac
for key in usage_statistics crash_reports; do
    printf '%s: "never"\n' "$key" > "$RO_CONF"
    RO_OUT="$(ks_wrapper "$RO_CONF")"
    case "$RO_OUT" in
        *ARGS:*) not_ok "reports: another value of $key is refused before the binary runs: $RO_OUT" ;;
        *"$key 'never' in "*" is not one of on, off"*) ok "reports: another value of $key is refused before the binary runs" ;;
        *) not_ok "reports: another value of $key is refused with the values it takes: $RO_OUT" ;;
    esac
done

# What the posture commands the installer runs itself find in their
# environment: "<usage statistics>,<crash reports>", - when it is not set.
# set -e as in the installer: a missing value must not end it.
ro_exported() {
    (
        set -e
        unset EDAMAME_USAGE_STATISTICS EDAMAME_CRASH_REPORTS
        CONFIG_USAGE_STATISTICS="$2"; CONFIG_CRASH_REPORTS="$3"
        export_report_opt_outs "$1"
        sh -c 'printf "%s,%s" "${EDAMAME_USAGE_STATISTICS--}" "${EDAMAME_CRASH_REPORTS--}"'
    )
}
rm -f "$RO_CONF"
assert_eq "reports: nothing said, nothing exported" "$(ro_exported "$RO_CONF" "" "")" "-,-"
assert_eq "reports: an option reaches the installer's own commands" "$(ro_exported "$RO_CONF" off "")" "off,-"
cp "$PACKAGED_CONF" "$RO_CONF"
assert_eq "reports: the packaged conf exports nothing" "$(ro_exported "$RO_CONF" "" "")" "-,-"
printf '%s\n' 'usage_statistics: "on"' 'crash_reports: "off"' > "$RO_CONF"
assert_eq "reports: the service's off reaches the installer's own commands" "$(ro_exported "$RO_CONF" "" "")" "-,off"
assert_eq "reports: this run's option comes before the conf" "$(ro_exported "$RO_CONF" off on)" "off,-"
printf '%s\n' 'usage_statistics: "never"' > "$RO_CONF"
assert_eq "reports: a value that cannot be read counts as off" "$(ro_exported "$RO_CONF" "" "")" "off,-"
assert_eq "reports: the variables cross sudo by name" "$(grep -c '^DAEMON_ENV_NAMES=.*EDAMAME_USAGE_STATISTICS,EDAMAME_CRASH_REPORTS' "$INSTALL_SH")" "1"
RO_EXPORT_LINE="$(grep -n 'export_report_opt_outs /etc/edamame_posture.conf' "$INSTALL_SH" | cut -d: -f1)"
RO_STATUS_LINE="$(grep -n 'check_existing_installation || true' "$INSTALL_SH" | cut -d: -f1)"
if [ "${RO_EXPORT_LINE:-999999}" -lt "${RO_STATUS_LINE:-0}" ]; then
    ok "reports: the installer exports them before it runs the installed binary"
else
    not_ok "reports: the installer exports them before it runs the installed binary"
fi

if binary_has_report_opt_outs "$WORK/posture_name_lookup"; then
    not_ok "reports: a binary without the flags is told apart"
else
    ok "reports: a binary without the flags is told apart"
fi
cat > "$WORK/posture_reports" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture background-start-disconnected [OPTIONS]" "      --no-usage-statistics" "      --no-crash-reports"
STUB
chmod +x "$WORK/posture_reports"
if binary_has_report_opt_outs "$WORK/posture_reports"; then
    ok "reports: a binary with the flags is recognized"
else
    not_ok "reports: a binary with the flags is recognized"
fi
assert_eq "reports: the installer passes the flags to the daemon it starts" "$(grep -cE '\[ "\$CONFIG_(USAGE_STATISTICS|CRASH_REPORTS)" = "off" \] && set -- "\$@" --no-(usage-statistics|crash-reports)$' "$INSTALL_SH")" "2"
assert_eq "reports: the direct start checks the binary first" "$(grep -cE '^[[:space:]]+if ! binary_has_report_opt_outs "\$RESOLVED_BINARY_PATH"; then' "$INSTALL_SH")" "1"

# --- 11. the installer never prints the key or the PIN --------------------
# Every place install.sh logs a credential-bearing variable would show up as
# an info/warn/error/echo line interpolating one of them.
LEAKS="$(grep -nE '^[[:space:]]*(info|warn|error|echo|printf)[[:space:]].*\$\{?(CONFIG_LLM_API_KEY|SVC_(LLM|CLAUDE|OPENAI)_API_KEY|ESC_[A-Z_]*API_KEY|EDAMAME_LLM_API_KEY|CONFIG_PIN|SVC_PIN|EDAMAME_PIN)' "$INSTALL_SH")"
if [ -z "$LEAKS" ]; then ok "install.sh logs no API key or PIN variable"; else not_ok "install.sh logs an API key or PIN variable: $LEAKS"; fi
# The only allowed --pin on argv is the fallback for a binary that cannot read
# EDAMAME_PIN (pre-2.0.2), guarded by binary_reads_pin_env on the line above.
PIN_ARGV="$(grep -nE -B1 -- '--pin "\$' "$INSTALL_SH" | grep -vE 'binary_reads_pin_env|--$' | grep -E -- '--pin "\$' | grep -vE 'set -- "\$@" --pin "\$CONFIG_PIN"')"
PIN_ARGV_GUARDED="$(grep -nE -B1 -- 'set -- "\$@" --pin "\$CONFIG_PIN"' "$INSTALL_SH" | grep -c 'binary_reads_pin_env')"
if [ -z "$PIN_ARGV" ] && [ "$PIN_ARGV_GUARDED" = "1" ]; then ok "install.sh puts the PIN on a command line only for a binary that cannot read EDAMAME_PIN"; else not_ok "install.sh puts the PIN on a command line: [$PIN_ARGV] guarded=[$PIN_ARGV_GUARDED]"; fi
WRAP_ARGV="$(grep -nE -- '--pin ' "$WRAPPER")"
if [ -z "$WRAP_ARGV" ]; then ok "wrapper never puts the PIN on a command line"; else not_ok "wrapper puts the PIN on a command line: $WRAP_ARGV"; fi

# --- The PIN reaches a pre-2.0.2 binary on argv (2026-09-28 regression) ---
# The posture action runs this raw-main installer against the latest RELEASE.
# A binary without --pin-file ignores EDAMAME_PIN, so it must get --pin.
cat > "$WORK/posture_old" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture start [OPTIONS]" "  -p, --pin <PIN>  PIN [default: \"\"]"
STUB
cat > "$WORK/posture_new" <<'STUB'
#!/bin/sh
printf '%s\n' "Usage: edamame_posture start [OPTIONS]" "  -p, --pin <PIN>  PIN" "      --pin-file <PATH>  Read the PIN from this file"
STUB
chmod +x "$WORK/posture_old" "$WORK/posture_new"
if binary_reads_pin_env "$WORK/posture_old"; then
    not_ok "a binary without --pin-file is not trusted to read EDAMAME_PIN"
else
    ok "a binary without --pin-file is not trusted to read EDAMAME_PIN"
fi
if binary_reads_pin_env "$WORK/posture_new"; then
    ok "a binary with --pin-file reads EDAMAME_PIN"
else
    not_ok "a binary with --pin-file reads EDAMAME_PIN"
fi
if [ -n "${EDAMAME_POSTURE_OLD_BINARY:-}" ] && [ -x "$EDAMAME_POSTURE_OLD_BINARY" ]; then
    if binary_reads_pin_env "$EDAMAME_POSTURE_OLD_BINARY"; then
        not_ok "the released pre-2.0.2 binary gets the PIN on argv ($EDAMAME_POSTURE_OLD_BINARY)"
    else
        ok "the released pre-2.0.2 binary gets the PIN on argv ($EDAMAME_POSTURE_OLD_BINARY)"
    fi
fi

# --- An upgrade keeps a locally written conf (2.0.1 -> 2.0.2, 2026-09-29) ---
# dpkg's conffile prompt read EOF on a host whose conf an earlier run wrote,
# the upgrade failed, the rollback purged the conf with the credentials in it
# and the binary fallback was verified through dash's stale path cache.
# apt-get and dpkg are stand-in executables first on PATH: dash rejects a
# function named apt-get ("Bad function name"), which stopped this file there.
APT_ARGS_LOG="$WORK/apt_args"
MOCK_BIN="$WORK/mock_bin"
mkdir -p "$MOCK_BIN"
# shellcheck disable=SC2016 # expanded by the stand-ins, not here
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "$APT_ARGS_LOG"\n' > "$MOCK_BIN/apt-get"
# shellcheck disable=SC2016
printf '#!/bin/sh\ncase "$*" in *--purge*) rm -f "$SERVICE_CONF_PATH" ;; esac\nexit 0\n' > "$MOCK_BIN/dpkg"
chmod +x "$MOCK_BIN/apt-get" "$MOCK_BIN/dpkg"
export APT_ARGS_LOG SERVICE_CONF_PATH
SAVED_PATH="$PATH"
PATH="$MOCK_BIN:$PATH"
: > "$APT_ARGS_LOG"
apt_install_posture_package
case "$(cat "$APT_ARGS_LOG")" in
    *"install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold edamame-posture"*)
        ok "the package install keeps a locally modified conf without prompting" ;;
    *) not_ok "the package install keeps a locally modified conf without prompting (got: $(cat "$APT_ARGS_LOG"))" ;;
esac

# --version below what the installed desktop app depends on: apt would remove
# the app, so the installer stops before it changes anything.
cat > "$MOCK_BIN/dpkg-query" <<'STUB'
#!/bin/sh
[ -n "$APP_PACKAGE" ] || exit 1
printf '%s\n' "$APP_PACKAGE"
STUB
cat > "$MOCK_BIN/dpkg" <<'STUB'
#!/bin/sh
# Versions of the form X.Y.Z-1, one digit each.
case "$1:$3" in
    --compare-versions:lt) [ "$(printf '%s\n' "$2" "$4" | sort | head -n 1)" = "$2" ] && [ "$2" != "$4" ]; exit $? ;;
esac
case "$*" in *--purge*) rm -f "$SERVICE_CONF_PATH" ;; esac
exit 0
STUB
chmod +x "$MOCK_BIN/dpkg-query" "$MOCK_BIN/dpkg"
export APP_PACKAGE
APP_PACKAGE="install ok installed|edamame-posture (>= 2.4.3), libgtk-3-0"
if [ "$(app_needs_newer_posture 2.4.2-1)" = 2.4.3 ]; then ok "the app needs a later version than --version"; else not_ok "the app needs a later version than --version"; fi
if app_needs_newer_posture 2.4.3-1 > /dev/null; then not_ok "the app runs with its own version"; else ok "the app runs with its own version"; fi
if app_needs_newer_posture 2.4.4-1 > /dev/null; then not_ok "the app runs with a later version"; else ok "the app runs with a later version"; fi
: > "$APT_ARGS_LOG"
rc=0
said=$( (CONFIG_VERSION=2.4.2; install_linux_via_apt) 2>&1) || rc=$?
case "$rc:$(cat "$APT_ARGS_LOG"):$said" in
    1::*"needs edamame-posture 2.4.3 or later"*"Nothing was changed"*) ok "--version below what the app needs: refused, apt not called" ;;
    *) not_ok "--version below what the app needs: refused, apt not called (got: $rc, $(cat "$APT_ARGS_LOG"), $said)" ;;
esac
APP_PACKAGE="install ok installed|edamame-posture, libgtk-3-0"
if app_needs_newer_posture 2.4.0-1 > /dev/null; then not_ok "a released app (no version in its dependency): any version"; else ok "a released app (no version in its dependency): any version"; fi
APP_PACKAGE="deinstall ok config-files|edamame-posture (>= 2.4.3)"
if app_needs_newer_posture 2.4.2-1 > /dev/null; then not_ok "an app that was removed: any version"; else ok "an app that was removed: any version"; fi
APP_PACKAGE=""
if app_needs_newer_posture 2.4.2-1 > /dev/null; then not_ok "no app: any version"; else ok "no app: any version"; fi

# --version of a version the APT repository does not hold yet: the release
# pipeline tests a version before it is published, and the repository gets
# it only at the publication (2.3.6). The release's own .deb is installed.
# The mock answers as apt does (2.8 and 3.2): `show pkg=version` exits 0 even
# for a version no repository has, `madison pkg` lists the versions they hold.
# shellcheck disable=SC2016
printf '#!/bin/sh\nprintf "apt-cache %%s\\n" "$*" >> "$APT_ARGS_LOG"\nif [ "$1" = madison ]; then for v in $APT_REPO_VERSIONS; do printf "%%s | %%s | https://repo.example stable/main amd64 Packages\\n" "$2" "$v"; done; fi\nexit 0\n' > "$MOCK_BIN/apt-cache"
chmod +x "$MOCK_BIN/apt-cache"
: > "$APT_ARGS_LOG"
(
    CONFIG_VERSION=9.9.9
    APT_REPO_VERSIONS="2.3.5-1"
    export APT_REPO_VERSIONS
    fetch_release_package() {
        printf 'fetch %s\n' "$1" >> "$APT_ARGS_LOG"
        RELEASE_PACKAGE_DIR="$WORK/relpkg"
        mkdir -p "$RELEASE_PACKAGE_DIR"
        RELEASE_PACKAGE_FILE="$RELEASE_PACKAGE_DIR/$1"
        : > "$RELEASE_PACKAGE_FILE"
    }
    apt_install_posture_package > /dev/null 2>&1
)
case "$(cat "$APT_ARGS_LOG")" in
    *"apt-cache madison edamame-posture"*"fetch edamame-posture_9.9.9-1_"*".deb"*"install -y --allow-downgrades"*"$WORK/relpkg/edamame-posture_9.9.9-1_"*)
        ok "--version, not in the repository: the release's .deb is installed" ;;
    *) not_ok "--version, not in the repository: the release's .deb is installed (got: $(cat "$APT_ARGS_LOG"))" ;;
esac
if [ -e "$WORK/relpkg" ]; then not_ok "the downloaded .deb is removed after the install"; else ok "the downloaded .deb is removed after the install"; fi
: > "$APT_ARGS_LOG"
(
    CONFIG_VERSION=9.9.9
    APT_REPO_VERSIONS="9.9.9-1 2.3.5-1"
    export APT_REPO_VERSIONS
    fetch_release_package() { printf 'fetch %s\n' "$1" >> "$APT_ARGS_LOG"; }
    apt_install_posture_package > /dev/null 2>&1
)
case "$(cat "$APT_ARGS_LOG")" in
    *fetch*) not_ok "--version, in the repository: the repository's package (got: $(cat "$APT_ARGS_LOG"))" ;;
    *"--force-confold edamame-posture=9.9.9-1"*) ok "--version, in the repository: the repository's package" ;;
    *) not_ok "--version, in the repository: the repository's package (got: $(cat "$APT_ARGS_LOG"))" ;;
esac
: > "$APT_ARGS_LOG"
rc=0
(
    CONFIG_VERSION=9.9.9
    APT_REPO_VERSIONS="2.3.5-1"
    export APT_REPO_VERSIONS
    fetch_release_package() { return 1; }
    apt_install_posture_package > /dev/null 2>&1
) || rc=$?
case "$rc:$(cat "$APT_ARGS_LOG")" in
    0:*|*" install "*) not_ok "--version, no package to fetch: nothing installed, the caller falls back (rc $rc: $(cat "$APT_ARGS_LOG"))" ;;
    *) ok "--version, no package to fetch: nothing installed, the caller falls back" ;;
esac

# fetch_release_package: the download is checked against the release's
# checksums (SHA256SUMS and GitHub's digest), offline here.
PKG_BYTES="$WORK/pkg_bytes"
printf 'a package\n' > "$PKG_BYTES"
PKG_SHA=$(compute_sha256 "$PKG_BYTES")
fetch_case() {
    (
        CONFIG_VERSION=9.9.9
        download_file() { cp "$PKG_BYTES" "$2"; }
        RELEASE_SUMS_VERSION=9.9.9
        RELEASE_SUMS_STATE=found
        RELEASE_SUMS="$1  edamame-posture_9.9.9-1_amd64.deb"
        GITHUB_RELEASES_RESPONSE="{\"assets\":[{\"name\":\"edamame-posture_9.9.9-1_amd64.deb\",\"digest\":\"sha256:$2\"}]}"
        if fetch_release_package edamame-posture_9.9.9-1_amd64.deb; then
            printf 'file=%s\n' "$RELEASE_PACKAGE_FILE"
            [ -s "$RELEASE_PACKAGE_FILE" ] && printf 'present\n'
            rm -rf "$RELEASE_PACKAGE_DIR"
        fi
    ) 2>&1
}
case "$(fetch_case "$PKG_SHA" "$PKG_SHA")" in
    *"present"*) ok "fetch_release_package: a download that matches its release's checksums" ;;
    *) not_ok "fetch_release_package: a download that matches its release's checksums" ;;
esac
OTHER_SHA=$(printf '%064d' 7)
case "$(fetch_case "$OTHER_SHA" "$OTHER_SHA")" in
    *present*) not_ok "fetch_release_package: a download that does not match is refused" ;;
    *"Checksum verification failed"*) ok "fetch_release_package: a download that does not match is refused" ;;
    *) not_ok "fetch_release_package: a download that does not match is refused (no message)" ;;
esac
case "$(fetch_case "$PKG_SHA" "$OTHER_SHA")" in
    *present*) not_ok "fetch_release_package: SHA256SUMS and GitHub's digest that disagree are refused" ;;
    *) ok "fetch_release_package: SHA256SUMS and GitHub's digest that disagree are refused" ;;
esac
rm -f "$MOCK_BIN/apt-cache"

SERVICE_CONF_PATH="$WORK/rollback.conf"
printf 'edamame_user: "runner"\nedamame_pin: "1234567"\n' > "$SERVICE_CONF_PATH"
chmod 600 "$SERVICE_CONF_PATH"
rollback_broken_deb_package > /dev/null 2>&1
assert_eq "the rollback keeps the conf the purge deleted" \
    "$(cat "$SERVICE_CONF_PATH" 2>/dev/null)" "$(printf 'edamame_user: "runner"\nedamame_pin: "1234567"')"
assert_eq "the kept conf stays 0600" "$(file_mode "$SERVICE_CONF_PATH")" "600"
assert_eq "the rollback leaves no copy behind" \
    "$(find "$WORK" -name 'rollback.conf.rollback.*' | wc -l | tr -d ' ')" "0"
rm -f "$SERVICE_CONF_PATH"
rollback_broken_deb_package > /dev/null 2>&1
if [ -e "$SERVICE_CONF_PATH" ]; then
    not_ok "the rollback creates no conf when there was none"
else
    ok "the rollback creates no conf when there was none"
fi
PATH="$SAVED_PATH"

if command -v dash >/dev/null 2>&1; then
    mkdir -p "$WORK/usr_bin" "$WORK/usr_local_bin"
    printf '#!/bin/sh\necho old\n' > "$WORK/usr_bin/edamame_posture"
    printf '#!/bin/sh\necho new\n' > "$WORK/usr_local_bin/edamame_posture"
    chmod +x "$WORK/usr_bin/edamame_posture" "$WORK/usr_local_bin/edamame_posture"
    resolved=$(PATH="$WORK/usr_bin:$WORK/usr_local_bin:/usr/bin:/bin" dash -c '
        command -v edamame_posture >/dev/null
        rm -f "'"$WORK"'/usr_bin/edamame_posture"
        hash -r 2>/dev/null || true
        command -v edamame_posture')
    assert_eq "dash resolves the binary again after the purged path is gone" \
        "$resolved" "$WORK/usr_local_bin/edamame_posture"
    grep -q '^hash -r 2>/dev/null || true$' "$INSTALL_SH" \
        && ok "the verification clears the shell's command cache" \
        || not_ok "the verification clears the shell's command cache"
fi

# --- macOS installs the PKG only (2.0.3) -----------------------------------
# The raw macOS binary carries the Endpoint Security entitlement without the
# provisioning profile only the PKG's bundle embeds: macOS kills it at launch
# (exit 137, run 36508531168). --force-binary installs the PKG, --debug-build
# the debug PKG, and nothing falls back to a raw binary.
assert_eq "release PKG asset name" "$(macos_pkg_name 2.0.3)" "edamame-posture-macos-2.0.3.pkg"
assert_eq "debug PKG asset name" "$(macos_pkg_name 2.0.3 debug)" "edamame-posture-macos-2.0.3-debug.pkg"
# The posture action passes --debug-build on macOS only to an installer that
# names the debug PKG; keep the string it looks for.
if grep -q -- '-debug.pkg' "$INSTALL_SH"; then
    ok "install.sh carries the -debug.pkg marker the posture action probes"
else
    not_ok "install.sh carries the -debug.pkg marker the posture action probes"
fi

PKG_LOG="$WORK/pkg_calls"
# Stand-ins for what install_macos_via_pkg calls (invoked through it).
# shellcheck disable=SC2329
fetch_latest_release_tag() { LATEST_RELEASE_TAG_PRIMARY="2.0.3"; LATEST_RELEASE_TAG_SECONDARY="2.0.2"; return 0; }
# shellcheck disable=SC2329
download_file() {
    printf 'download %s\n' "$1" >> "$PKG_LOG"
    case "$1" in
        *"${PKG_MISSING:-no-such-asset}"*) return 1 ;;
    esac
    printf 'pkg' > "$2"
}
# shellcheck disable=SC2329
installer() { printf 'installer %s\n' "$*" >> "$PKG_LOG"; return "${INSTALLER_RC:-0}"; }
# The checksum check has its own tests below (a stand-in curl plays GitHub).
# shellcheck disable=SC2329
verify_release_download() { printf 'verify %s %s\n' "$1" "$2" >> "$PKG_LOG"; return 0; }
SUDO=""
reset_pkg() { : > "$PKG_LOG"; INSTALL_METHOD=""; BINARY_PATH=""; PKG_MISSING=""; INSTALLER_RC=0; }

reset_pkg
install_macos_via_pkg debug > /dev/null 2>&1
rc=$?
assert_eq "debug PKG: installs" "$rc" "0"
case "$(cat "$PKG_LOG")" in
    *"download https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.0.3/edamame-posture-macos-2.0.3-debug.pkg"*"installer -verboseR -pkg "*" -target /"*)
        ok "debug PKG: the latest release's debug PKG goes to installer" ;;
    *) not_ok "debug PKG: the latest release's debug PKG goes to installer ($(cat "$PKG_LOG"))" ;;
esac
assert_eq "debug PKG: install method" "$INSTALL_METHOD" "pkg"
assert_eq "debug PKG: binary is the bundle link" "$BINARY_PATH" "/usr/local/bin/edamame_posture"

reset_pkg
install_macos_via_pkg > /dev/null 2>&1
case "$(cat "$PKG_LOG")" in
    *"/v2.0.3/edamame-posture-macos-2.0.3.pkg"*) ok "release PKG: the latest release's PKG" ;;
    *) not_ok "release PKG: the latest release's PKG ($(cat "$PKG_LOG"))" ;;
esac
case "$(cat "$PKG_LOG")" in
    *"-debug.pkg"*) not_ok "release PKG: never the debug PKG" ;;
    *) ok "release PKG: never the debug PKG" ;;
esac

reset_pkg
PKG_MISSING="macos-2.0.3-debug.pkg"
install_macos_via_pkg debug > /dev/null 2>&1
case "$(cat "$PKG_LOG")" in
    *"/v2.0.2/edamame-posture-macos-2.0.2-debug.pkg"*) ok "debug PKG missing from the latest release: the previous release's debug PKG" ;;
    *) not_ok "debug PKG missing from the latest release: the previous release's debug PKG ($(cat "$PKG_LOG"))" ;;
esac

reset_pkg
PKG_MISSING="edamame-posture-macos-"
if install_macos_via_pkg debug > /dev/null 2>&1; then
    not_ok "no debug PKG anywhere: the install fails"
else
    ok "no debug PKG anywhere: the install fails"
fi
case "$(cat "$PKG_LOG")" in
    *universal-apple-darwin*|*"installer "*) not_ok "no debug PKG anywhere: no raw binary, no installer run ($(cat "$PKG_LOG"))" ;;
    *) ok "no debug PKG anywhere: no raw binary, no installer run" ;;
esac

reset_pkg
INSTALLER_RC=1
if install_macos_via_pkg > /dev/null 2>&1; then
    not_ok "a failing installer is a failed install"
else
    ok "a failing installer is a failed install"
fi
assert_eq "a failing installer sets no install method" "$INSTALL_METHOD" ""

# There is no raw macOS binary to prepare: asking for one stops with a reason.
PREP_OUT="$( (prepare_binary_artifact macos "") 2>&1)"
PREP_RC=$?
if [ "$PREP_RC" -ne 0 ] && printf '%s' "$PREP_OUT" | grep -q "PKG only"; then
    ok "no raw macOS binary: prepare_binary_artifact refuses with a reason"
else
    not_ok "no raw macOS binary: prepare_binary_artifact refuses with a reason (rc=$PREP_RC: $PREP_OUT)"
fi
FAIL_OUT="$( (macos_install_failed "the debug PKG (--debug-build)") 2>&1)"
FAIL_RC=$?
case "$FAIL_RC:$FAIL_OUT" in
    1:*"Could not install the debug PKG (--debug-build) on macOS"*"provisioning profile"*) ok "a failed macOS install explains why there is no binary fallback" ;;
    *) not_ok "a failed macOS install explains why there is no binary fallback (rc=$FAIL_RC: $FAIL_OUT)" ;;
esac
unset -f fetch_latest_release_tag download_file installer verify_release_download

# Only the PKG's bundle binary, or the /usr/local/bin link to it, is the PKG.
MACOS_PKG_BINARY="$WORK/bundle/edamame_posture"
mkdir -p "$WORK/bundle" "$WORK/bin"
printf '#!/bin/sh\n' > "$MACOS_PKG_BINARY"; chmod +x "$MACOS_PKG_BINARY"
ln -s "$MACOS_PKG_BINARY" "$WORK/bin/edamame_posture"
printf '#!/bin/sh\n' > "$WORK/bin/edamame_posture_raw"
if macos_binary_is_from_pkg "$WORK/bin/edamame_posture"; then ok "the /usr/local/bin link into the bundle is the PKG"; else not_ok "the /usr/local/bin link into the bundle is the PKG"; fi
if macos_binary_is_from_pkg "$MACOS_PKG_BINARY"; then ok "the bundle binary is the PKG"; else not_ok "the bundle binary is the PKG"; fi
if macos_binary_is_from_pkg "$WORK/bin/edamame_posture_raw"; then not_ok "a raw binary is not the PKG"; else ok "a raw binary is not the PKG"; fi
rm -f "$MACOS_PKG_BINARY"
if macos_binary_is_from_pkg "$WORK/bin/edamame_posture"; then not_ok "a dangling link is not the PKG"; else ok "a dangling link is not the PKG"; fi

# --- No fallback version (2.0.3) -------------------------------------------
# When the latest release could not be determined, a binary install used to
# install a hardcoded 1.3.18 behind a warning (and did the same when the
# latest release's binary would not download). It now stops and names what
# did not answer. A stand-in curl first on PATH plays GitHub: the releases/
# latest redirect (MOCK_REDIRECT: 302:<tag>, an HTTP status, or 000 for no
# network), the API (MOCK_API: ok, a status, 000) and the release downloads,
# which answer for any version except those in MOCK_MISSING -- 1.3.18
# included, so an install of it would show.
# The stand-ins above replaced some installer functions: load them again.
# shellcheck disable=SC1090
EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
set +e
NET_BIN="$WORK/net_bin"
MOCK_LOG="$WORK/net_calls"
mkdir -p "$NET_BIN"
cat > "$NET_BIN/curl" <<'STUB'
#!/bin/sh
# Stand-in curl for install.sh's GitHub calls. Every release asset has known
# bytes (content); its SHA256SUMS (MOCK_SUMS: ok, unlisted, garbage, or a
# status; 404 for the versions in MOCK_NO_SUMS) and GitHub's digests
# (MOCK_API: ok, nodigest, wrongdigest, or a status) describe those bytes,
# and MOCK_TAMPER=1 serves other bytes.
url=""; out=""; fmt=""; fail=false
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -w) fmt="$2"; shift 2 ;;
        -H|--connect-timeout|--max-time|--proto|--retry|--retry-delay) shift 2 ;;
        --*) shift ;;
        -*) case "$1" in *f*) fail=true ;; esac; shift ;;
        *) url="$1"; shift ;;
    esac
done
echo "curl $url" >> "$MOCK_LOG"
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }
content() {
    printf '#!/bin/sh\necho "edamame_posture %s"\n# %s\n' "$1" "$2"
    [ "${3:-}" = tampered ] && printf '# tampered\n'
    return 0
}
assets() {
    for a in "edamame_posture-$1-x86_64-unknown-linux-gnu" "edamame_posture-$1-x86_64-unknown-linux-gnu-debug" \
             "edamame_posture-$1-x86_64-pc-windows-msvc.exe" "edamame-posture-macos-$1.pkg" "edamame-posture-macos-$1-debug.pkg"; do
        echo "$a"
    done
}
listed() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }
# One release object laid out like GitHub's (an uploader without a name
# between an asset's name and its digest). $3: its prerelease field.
release_json() {
    printf '  {\n    "tag_name": "v%s",\n    "name": "Release v%s",\n    "draft": false,\n    "prerelease": %s,\n    "assets": [\n' "$1" "$1" "${3:-false}"
    first=true
    for a in $(assets "$1"); do
        $first || printf ',\n'
        first=false
        printf '      {\n        "name": "%s",\n        "uploader": {\n          "login": "github-actions[bot]",\n          "type": "Bot"\n        },\n        "size": 42' "$a"
        case "$2" in
            ok) printf ',\n        "digest": "sha256:%s"' "$(content "$1" "$a" | sha)" ;;
            wrong) printf ',\n        "digest": "sha256:%s"' "$(printf 'other %s' "$a" | sha)" ;;
        esac
        printf ',\n        "browser_download_url": "https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v%s/%s"\n      }' "$1" "$a"
    done
    printf '\n    ]\n  }'
}
status=""; body=""; location=""
case "$url" in
    https://github.com/*/releases/latest)
        case "$MOCK_REDIRECT" in
            302:*) status=302; location="https://github.com/edamametechnologies/edamame_posture_cli/releases/tag/${MOCK_REDIRECT#302:}" ;;
            *) status="$MOCK_REDIRECT" ;;
        esac ;;
    https://api.github.com/*)
        case "$MOCK_API" in
            ok|nodigest|wrongdigest)
                status=200
                mode=ok
                [ "$MOCK_API" = nodigest ] && mode=none
                [ "$MOCK_API" = wrongdigest ] && mode=wrong
                # MOCK_PRERELEASE: a version being tested, a prerelease the
                # releases list shows first; /releases/tags/v<version> reads
                # one release (404 for the versions in MOCK_MISSING).
                case "$url" in
                    */releases/latest) body="$(release_json 2.0.3 "$mode")" ;;
                    */releases/tags/v*)
                        version="${url##*/releases/tags/v}"
                        if listed "$version" "$MOCK_MISSING"; then
                            status=404
                        elif [ "$version" = "${MOCK_PRERELEASE:-}" ]; then
                            body="$(release_json "$version" "$mode" true)"
                        else
                            body="$(release_json "$version" "$mode")"
                        fi ;;
                    *)
                        body="$(printf '[\n%s,\n%s\n]' "$(release_json 2.0.3 "$mode")" "$(release_json 2.0.2 "$mode")")"
                        if [ -n "${MOCK_PRERELEASE:-}" ]; then
                            body="$(printf '[\n%s,\n%s,\n%s\n]' "$(release_json "$MOCK_PRERELEASE" "$mode" true)" "$(release_json 2.0.3 "$mode")" "$(release_json 2.0.2 "$mode")")"
                        fi ;;
                esac ;;
            *) status="$MOCK_API" ;;
        esac ;;
    https://github.com/*/releases/download/v*/SHA256SUMS)
        version="${url#*/releases/download/v}"; version="${version%%/*}"
        status="${MOCK_SUMS:-ok}"
        listed "$version" "${MOCK_NO_SUMS:-}" && status=404
        case "$status" in
            ok) status=200; body="$(for a in $(assets "$version"); do printf '%s  %s\n' "$(content "$version" "$a" | sha)" "$a"; done)" ;;
            unlisted) status=200; body="$(printf '%s  edamame_posture-%s-some-other-target\n' "$(printf x | sha)" "$version")" ;;
            garbage) status=200; body='<html><body>Proxy error</body></html>' ;;
        esac ;;
    https://github.com/*/releases/download/v*)
        version="${url#*/releases/download/v}"; name="${version#*/}"; version="${version%%/*}"
        if listed "$version" "$MOCK_MISSING"; then
            status=404
        else
            status=200
            body="$(content "$version" "$name" "${MOCK_TAMPER:+tampered}")"
        fi ;;
    *) status=000 ;;
esac
if [ "$status" = "000" ]; then
    [ -n "$fmt" ] && printf '000'
    exit 6
fi
if [ -n "$location" ] || [ -z "$body" ]; then
    headers="$(printf 'HTTP/2 %s\r\n' "$status")"
    [ -n "$location" ] && headers="$(printf '%s\nlocation: %s\r' "$headers" "$location")"
    [ -n "$out" ] && printf '%s\n' "$headers" > "$out"
fi
if [ "$fail" = true ] && [ "$status" -ge 400 ]; then
    exit 22
fi
if [ -n "$body" ]; then
    if [ -n "$out" ]; then printf '%s\n' "$body" > "$out"; else printf '%s\n' "$body"; fi
fi
[ -n "$fmt" ] && printf '%s' "$status"
exit 0
STUB
chmod +x "$NET_BIN/curl"
MOCK_SUMS=ok; MOCK_NO_SUMS=""; MOCK_TAMPER=""
MOCK_PRERELEASE=""
export MOCK_LOG MOCK_REDIRECT MOCK_API MOCK_MISSING MOCK_SUMS MOCK_NO_SUMS MOCK_TAMPER MOCK_PRERELEASE
NET_SAVED_PATH="$PATH"
PATH="$NET_BIN:$PATH"

# One binary install (or a macOS PKG install) in a subshell: an `error` exits
# only the subshell. NET_RC is its exit status, NET_OUT its output.
net_run() {
    : > "$MOCK_LOG"
    rm -rf "$WORK/net_inst"
    mkdir -p "$WORK/net_inst"
    NET_OUT="$(
        INSTALL_DIR="$WORK/net_inst"; PLATFORM=linux; LINUX_ARCH_NORMALIZED=x86_64
        CONFIG_DEBUG_BUILD=false; SUDO=""; INSTALL_METHOD=""; GITHUB_TOKEN=""
        LATEST_RELEASE_TAG_PRIMARY=""; LATEST_RELEASE_TAG_SECONDARY=""; GITHUB_RELEASES_RESPONSE=""
        RELEASE_SUMS_VERSION=""; CONFIG_VERSION="${NET_VERSION:-}"
        "$@"
        rc=$?
        printf 'RC=%s BINARY_INSTALL_ERROR=%s MACOS_PKG_ERROR=%s\n' "$rc" "${BINARY_INSTALL_ERROR:-}" "${MACOS_PKG_ERROR:-}"
        exit "$rc"
    )"
    NET_RC=$?
}
# Release downloads other than SHA256SUMS.
downloads() { grep '/releases/download/' "$MOCK_LOG" | grep -vc '/SHA256SUMS$'; }
installed_version() { sh "$WORK/net_inst/edamame_posture" 2>/dev/null; }

MOCK_REDIRECT="302:v2.0.3"; MOCK_API=ok; MOCK_MISSING=""
net_run install_binary_release linux gnu
assert_eq "latest release: installs" "$NET_RC" "0"
assert_eq "latest release: the latest binary" "$(installed_version)" "edamame_posture 2.0.3"

MOCK_REDIRECT="302:v2.0.3"; MOCK_API=403; MOCK_MISSING=""
net_run install_binary_release linux gnu
assert_eq "API refused (403), the redirect answers: installs the latest" "$(installed_version)" "edamame_posture 2.0.3"

MOCK_REDIRECT="302:v2.0.3"; MOCK_API=ok; MOCK_MISSING="2.0.3"
net_run install_binary_release linux gnu
assert_eq "latest binary missing (404), the API named the previous release: installs it" "$(installed_version)" "edamame_posture 2.0.2"

for case_spec in "404:404:answered HTTP 404" "403:403:answered HTTP 403" "000:000:did not answer (no network, or a proxy or firewall refused the connection)"; do
    MOCK_REDIRECT="${case_spec%%:*}"; rest="${case_spec#*:}"; MOCK_API="${rest%%:*}"; want="${rest#*:}"; MOCK_MISSING=""
    net_run install_binary_release linux gnu
    assert_eq "lookup $MOCK_REDIRECT: the install stops" "$NET_RC" "1"
    case "$NET_OUT" in
        *"[ERROR]"*"Could not determine the latest EDAMAME Posture release: https://github.com/edamametechnologies/edamame_posture_cli/releases/latest ${want}, and the GitHub API (api.github.com) returned no release."*"pin a release with --version X.Y.Z"*"/releases."*)
            ok "lookup $MOCK_REDIRECT: the message names what did not answer" ;;
        *) not_ok "lookup $MOCK_REDIRECT: the message names what did not answer: $NET_OUT" ;;
    esac
    assert_eq "lookup $MOCK_REDIRECT: no download, 1.3.18 or other" "$(downloads)" "0"
    assert_eq "lookup $MOCK_REDIRECT: nothing installed" "$(installed_version)" ""
done
case "$(cat "$MOCK_LOG")" in
    *"curl https://github.com/edamametechnologies/edamame_posture_cli/releases/latest"*"curl https://api.github.com/repos/edamametechnologies/edamame_posture_cli/releases"*) ok "the lookup tried the redirect and the API" ;;
    *) not_ok "the lookup tried the redirect and the API: $(cat "$MOCK_LOG")" ;;
esac

# The regression itself: the lookup does not answer while the downloads
# would, 1.3.18 included. The old installer installed 1.3.18 with exit 0.
MOCK_REDIRECT="000"; MOCK_API="000"; MOCK_MISSING=""
net_run install_binary_release linux gnu
assert_eq "no lookup, downloads available: the install stops" "$NET_RC" "1"
if grep -q '1\.3\.18' "$MOCK_LOG"; then not_ok "no lookup: 1.3.18 is never fetched"; else ok "no lookup: 1.3.18 is never fetched"; fi

MOCK_REDIRECT="302:v2.0.3"; MOCK_API=403; MOCK_MISSING="2.0.3"
net_run install_binary_release linux gnu
assert_eq "latest binary missing, no previous release known: the install stops" "$NET_RC" "1"
case "$NET_OUT" in
    *"[ERROR]"*"Failed to download EDAMAME Posture 2.0.3 from https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.0.3/edamame_posture-2.0.3-x86_64-unknown-linux-gnu."*)
        ok "latest binary missing: the message names the URL" ;;
    *) not_ok "latest binary missing: the message names the URL: $NET_OUT" ;;
esac
if grep -q '1\.3\.18' "$MOCK_LOG"; then not_ok "latest binary missing: 1.3.18 is never fetched"; else ok "latest binary missing: 1.3.18 is never fetched"; fi

MOCK_REDIRECT="302:v2.0.3"; MOCK_API=ok; MOCK_MISSING="2.0.3 2.0.2"
net_run install_binary_release linux gnu
case "$NET_RC:$NET_OUT" in
    1:*"Failed to download EDAMAME Posture 2.0.3 from "*", or the previous release from https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.0.2/"*)
        ok "latest and previous binaries missing: stops naming both URLs" ;;
    *) not_ok "latest and previous binaries missing: stops naming both URLs (rc=$NET_RC): $NET_OUT" ;;
esac

# Windows falls back to Chocolatey, which needs no version: the binary step
# warns and returns 1 instead of stopping the installer.
MOCK_REDIRECT="000"; MOCK_API="000"; MOCK_MISSING=""
net_run install_binary_release windows "" fallback
case "$NET_RC:$NET_OUT" in
    1:*"[WARN]"*"Could not determine the latest EDAMAME Posture release"*"RC=1 BINARY_INSTALL_ERROR=Could not determine the latest EDAMAME Posture release"*)
        ok "fallback mode: warns and returns 1 for the package manager to try" ;;
    *) not_ok "fallback mode: warns and returns 1 for the package manager to try (rc=$NET_RC): $NET_OUT" ;;
esac
case "$NET_OUT" in
    *"[ERROR]"*) not_ok "fallback mode: no [ERROR]" ;;
    *) ok "fallback mode: no [ERROR]" ;;
esac

# Keeping an installed binary needs no version: the lookup failure is
# reported to the caller, which does not stop.
net_run prepare_binary_artifact linux gnu
case "$NET_RC:$NET_OUT" in
    1:*"RC=1 "*) ok "prepare_binary_artifact returns 1 on a failed lookup, without stopping" ;;
    *) not_ok "prepare_binary_artifact returns 1 on a failed lookup, without stopping (rc=$NET_RC): $NET_OUT" ;;
esac

# The macOS PKG: the same lookup failure is named, and no PKG of an older
# hardcoded release is tried.
# shellcheck disable=SC2329 # invoked by install_macos_via_pkg
installer() { printf 'installer %s\n' "$*" >> "$MOCK_LOG"; return 0; }
MOCK_REDIRECT="403"; MOCK_API="403"; MOCK_MISSING=""
net_run install_macos_via_pkg
case "$NET_RC:$NET_OUT" in
    1:*"MACOS_PKG_ERROR=Could not determine the latest EDAMAME Posture release: https://github.com/edamametechnologies/edamame_posture_cli/releases/latest answered HTTP 403"*)
        ok "macOS PKG: a failed lookup is named" ;;
    *) not_ok "macOS PKG: a failed lookup is named (rc=$NET_RC): $NET_OUT" ;;
esac
MOCK_REDIRECT="302:v2.0.3"; MOCK_API=403; MOCK_MISSING="2.0.3"
net_run install_macos_via_pkg
case "$NET_RC:$(downloads):$NET_OUT" in
    1:1:*"MACOS_PKG_ERROR=No .pkg could be downloaded (tried https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.0.3/edamame-posture-macos-2.0.3.pkg)."*)
        ok "macOS PKG: only the latest release's PKG is tried when no previous one is known" ;;
    *) not_ok "macOS PKG: only the latest release's PKG is tried when no previous one is known (rc=$NET_RC): $(cat "$MOCK_LOG") $NET_OUT" ;;
esac

# --- Prereleases and --version (2.3.6) ---------------------------------------
# The release pipeline assembles a version as a prerelease and tests it
# before it publishes it; the releases list shows it first all that time. The
# latest release is the newest published one; --version installs the release
# it names, a prerelease included, and nothing else.
MOCK_REDIRECT="302:v2.0.3"; MOCK_API=ok; MOCK_MISSING=""; MOCK_PRERELEASE="2.0.4"
net_run install_binary_release linux gnu
assert_eq "a prerelease listed first: the latest published release is installed" "$(installed_version)" "edamame_posture 2.0.3"
if grep -q '2\.0\.4' "$MOCK_LOG"; then not_ok "a prerelease listed first: never downloaded"; else ok "a prerelease listed first: never downloaded"; fi

MOCK_REDIRECT="000"
net_run install_binary_release linux gnu
assert_eq "a prerelease listed first, the API alone answers: the latest published release" "$(installed_version)" "edamame_posture 2.0.3"

MOCK_REDIRECT="302:v2.0.3"; MOCK_MISSING="2.0.3"
net_run install_binary_release linux gnu
assert_eq "a prerelease listed first, the latest binary missing: the previous published release, not the prerelease" "$(installed_version)" "edamame_posture 2.0.2"

MOCK_REDIRECT="302:v2.0.3"; MOCK_MISSING=""; NET_VERSION="2.0.4"
net_run install_binary_release linux gnu
assert_eq "--version 2.0.4 (a prerelease): installs it" "$(installed_version)" "edamame_posture 2.0.4"
case "$(cat "$MOCK_LOG")" in
    *"releases/latest"*) not_ok "--version: the latest release is not looked up" ;;
    *) ok "--version: the latest release is not looked up" ;;
esac
case "$NET_OUT" in
    *"GitHub reports its digest"*) ok "--version: the download is verified with the release's own digest" ;;
    *) not_ok "--version: the download is verified with the release's own digest: $NET_OUT" ;;
esac
if grep -q 'api.github.com/repos/edamametechnologies/edamame_posture_cli/releases/tags/v2.0.4' "$MOCK_LOG"; then
    ok "--version: the release is read by its tag"
else
    not_ok "--version: the release is read by its tag: $(cat "$MOCK_LOG")"
fi

NET_VERSION="2.0.2"
net_run install_binary_release linux gnu
assert_eq "--version 2.0.2 (an older published release): installs it" "$(installed_version)" "edamame_posture 2.0.2"

NET_VERSION="2.0.4"; MOCK_MISSING="2.0.4"
net_run install_binary_release linux gnu
case "$NET_RC:$NET_OUT" in
    1:*"Failed to download EDAMAME Posture 2.0.4 from https://github.com/edamametechnologies/edamame_posture_cli/releases/download/v2.0.4/"*"Asked for 2.0.4 (--version): no other release is installed in its place."*)
        ok "--version of a release without the binary: stops and says why" ;;
    *) not_ok "--version of a release without the binary: stops and says why (rc=$NET_RC): $NET_OUT" ;;
esac
assert_eq "--version of a release without the binary: no other release downloaded" "$(downloads)" "1"
assert_eq "--version of a release without the binary: nothing installed" "$(installed_version)" ""

NET_VERSION="2.0.4"; MOCK_MISSING=""
net_run install_macos_via_pkg
case "$NET_RC:$(cat "$MOCK_LOG")" in
    0:*"releases/download/v2.0.4/edamame-posture-macos-2.0.4.pkg"*)
        case "$(cat "$MOCK_LOG")" in
            *"macos-2.0.3.pkg"*|*"releases/latest"*) not_ok "--version on macOS: that PKG only: $(cat "$MOCK_LOG")" ;;
            *) ok "--version on macOS: that PKG only" ;;
        esac ;;
    *) not_ok "--version on macOS: that PKG only (rc=$NET_RC): $(cat "$MOCK_LOG") $NET_OUT" ;;
esac
NET_VERSION=""; MOCK_PRERELEASE=""

# fetch_latest_version and the fallback hint follow --version.
assert_eq "fetch_latest_version follows --version" "$(CONFIG_VERSION=2.0.4; fetch_latest_version)" "2.0.4"
case "$(CONFIG_VERSION=""; no_version_fallback_hint)" in
    *"--version X.Y.Z"*) ok "the hint names --version" ;;
    *) not_ok "the hint names --version" ;;
esac
for good in 2.3.6 10.0.12; do
    if requested_version_valid "$good"; then ok "--version $good is a version"; else not_ok "--version $good is a version"; fi
done
NL='
'
for bad in "" 2.3 v2.3.6 2.3.6-rc1 "2.3.6 --pin" latest 2.3.6.1 .2.3 2.3. 2..3 "2.3.6${NL}" "2.3.6${NL}9.9.9" "${NL}2.3.6" "2.3.6${NL}--pin"; do
    if requested_version_valid "$bad"; then not_ok "--version '$bad' is refused"; else ok "--version '$bad' is refused"; fi
done

# --- Downloads are verified, and fail closed (2.0.3) -------------------------
# A download is checked against the release's SHA256SUMS (a public asset
# since 2.0.2) and GitHub's asset digest; it installs only when it matches,
# or when the release publishes no checksum. The digest parsers are POSIX
# awk: they run here under every awk found (awk, gawk, mawk, busybox awk,
# original-awk), on the real v2.0.2 release JSON and SHA256SUMS in fixtures/.
FIXTURES="$REPO_ROOT/tests/installer/fixtures"
REAL_JSON="$(cat "$FIXTURES/release-v2.0.2-excerpt.json")"
COMPACT_JSON="$(printf '%s' "$REAL_JSON" | tr -d '\n' | sed 's/:  */:/g; s/,  */,/g; s/{  */{/g; s/\[  */[/g; s/  *}/}/g; s/  *]/]/g')"
FEED_JSON="$(cat "$FIXTURES/releases-feed-prerelease-first.json")"
FEED_COMPACT="$(printf '%s' "$FEED_JSON" | tr -d '\n' | sed 's/:  */:/g; s/,  */,/g; s/{  */{/g; s/\[  */[/g; s/  *}/}/g; s/  *]/]/g')"
AWK_SHIMS="$WORK/awk_shims"
AWK_SAVED_PATH="$PATH"
awk_count=0
for impl in awk gawk mawk "busybox awk" original-awk nawk; do
    # shellcheck disable=SC2086 # "busybox awk" is two words
    set -- $impl
    command -v "$1" >/dev/null 2>&1 || continue
    [ "$impl" = "busybox awk" ] && { busybox awk 'BEGIN{}' 2>/dev/null || continue; }
    shim="$AWK_SHIMS/$(printf '%s' "$impl" | tr ' ' '_')"
    mkdir -p "$shim"
    printf '#!/bin/sh\nexec %s %s "$@"\n' "$(command -v "$1")" "${2:-}" > "$shim/awk"
    chmod +x "$shim/awk"
    PATH="$shim:$AWK_SAVED_PATH"
    awk_count=$((awk_count + 1))
    for json_label in pretty compact; do
        json="$REAL_JSON"; [ "$json_label" = compact ] && json="$COMPACT_JSON"
        assert_eq "$impl, $json_label v2.0.2 JSON: the linux-gnu digest" \
            "$(get_asset_digest_from_json "$json" edamame_posture-2.0.2-x86_64-unknown-linux-gnu)" \
            "fd301bbbcbd53736a0005753039e414e86589642c5547a52b54cd48ccce3d5e3"
        assert_eq "$impl, $json_label v2.0.2 JSON: its -debug sibling is another asset" \
            "$(get_asset_digest_from_json "$json" edamame_posture-2.0.2-x86_64-unknown-linux-gnu-debug)" \
            "b1e48d8f92815734e3659e30ff81d9f6c31af30c35a66a2708c133f04785a2cf"
        assert_eq "$impl, $json_label v2.0.2 JSON: the PKG digest" \
            "$(get_asset_digest_from_json "$json" edamame-posture-macos-2.0.2.pkg)" \
            "0f09ae4118d5671aa720d1b46ea9016e6d4d06d541910f742a789fc8d1ab6277"
        if get_asset_digest_from_json "$json" edamame_posture-2.0.2-no-such-target >/dev/null; then
            not_ok "$impl, $json_label v2.0.2 JSON: an unlisted asset has no digest"
        else
            ok "$impl, $json_label v2.0.2 JSON: an unlisted asset has no digest"
        fi
    done
    if json_has_asset_digests "$REAL_JSON"; then ok "$impl: v2.0.2 JSON reports digests"; else not_ok "$impl: v2.0.2 JSON reports digests"; fi
    RELEASE_SUMS="$(cat "$FIXTURES/SHA256SUMS-v2.0.2")"
    assert_eq "$impl, v2.0.2 SHA256SUMS: the linux-gnu line" \
        "$(release_sums_digest edamame_posture-2.0.2-x86_64-unknown-linux-gnu)" \
        "fd301bbbcbd53736a0005753039e414e86589642c5547a52b54cd48ccce3d5e3"
    assert_eq "$impl, v2.0.2 SHA256SUMS: the debug PKG line, not the release PKG's" \
        "$(release_sums_digest edamame-posture-macos-2.0.2-debug.pkg)" \
        "eb8afa2067b10e140ab5328219b573c398d716520806bc2703a6c0143dd80949"
    RELEASE_SUMS="$(printf 'ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789 *edamame_posture-x\n')"
    assert_eq "$impl, SHA256SUMS: a binary-mode line, lowercased" "$(release_sums_digest edamame_posture-x)" \
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    assert_eq "$impl, SHA256SUMS: an unlisted asset" "$(release_sums_digest edamame_posture-y)" ""
    for json_label in pretty compact; do
        json="$FEED_JSON"; [ "$json_label" = compact ] && json="$FEED_COMPACT"
        assert_eq "$impl, $json_label feed (a draft and a prerelease first, quoted fields in bodies): the published tags" \
            "$(published_release_tags "$json" | tr '\n' ' ')" "2.3.5 2.3.4 "
    done
    assert_eq "$impl: a release without its prerelease field is left out" \
        "$(published_release_tags '[{"tag_name": "v1.0.1", "draft": false}, {"tag_name": "v1.0.0", "draft": false, "prerelease": false}]' | tr '\n' ' ')" "1.0.0 "
    assert_eq "$impl: the single release /releases/tags reads" \
        "$(published_release_tags '{"tag_name":"v2.0.0","draft":false,"prerelease":false}')" "2.0.0"
    # The fields in any order, pretty or compact (GitHub's order put tag_name
    # first, which the earlier reader relied on).
    assert_eq "$impl: prerelease and draft before tag_name" \
        "$(published_release_tags '[{"prerelease":true,"draft":false,"tag_name":"v3.0.0"},{"draft":false,"prerelease":false,"tag_name":"v2.9.0"}]' | tr '\n' ' ')" "2.9.0 "
    assert_eq "$impl: prerelease and draft before tag_name, pretty" \
        "$(published_release_tags "$(printf '[\n  {\n    "prerelease": true,\n    "draft": false,\n    "tag_name": "v3.0.0"\n  },\n  {\n    "draft": false,\n    "prerelease": false,\n    "tag_name": "v2.9.0"\n  }\n]\n')" | tr '\n' ' ')" "2.9.0 "
    assert_eq "$impl: the fields of a nested object are not the release's" \
        "$(published_release_tags '[{"author":{"tag_name":"v9.9.9","draft":false,"prerelease":false},"tag_name":"v3.0.0","draft":false,"prerelease":true,"assets":[{"name":"a","draft":false}]},{"assets":[],"tag_name":"v2.9.0","prerelease":false,"draft":false}]' | tr '\n' ' ')" "2.9.0 "
    assert_eq "$impl: braces, escaped quotes and the field names inside a body" \
        "$(published_release_tags '[{"body":"x {\"tag_name\": \"v9.9.9\", \"draft\": false} \\\" }","tag_name":"v3.0.0","prerelease":true,"draft":false},{"tag_name":"v2.9.0","body":"} ] {","draft":false,"prerelease":false}]' | tr '\n' ' ')" "2.9.0 "
    assert_eq "$impl: a release object that does not close is left out" \
        "$(published_release_tags '[{"tag_name":"v2.9.0","draft":false,"prerelease":false},{"tag_name":"v3.0.0","draft":false,"prerelease":false' | tr '\n' ' ')" "2.9.0 "
done
PATH="$AWK_SAVED_PATH"
RELEASE_SUMS=""
if [ "$awk_count" -ge 1 ]; then ok "the digest parsers ran under $awk_count awk implementation(s)"; else not_ok "no awk found for the digest parsers"; fi

# check_verified <label> <expected rc> <pattern in the output>: the pattern
# is a shell pattern (* matches anything); brackets are left out of it.
check_verified() {
    case "$NET_RC:$NET_OUT" in
        $2:*$3*) ok "$1" ;;
        *) not_ok "$1 (rc=$NET_RC): $NET_OUT" ;;
    esac
}
BIN="edamame_posture-2.0.3-x86_64-unknown-linux-gnu"
reset_net() { MOCK_REDIRECT="302:v2.0.3"; MOCK_API=ok; MOCK_SUMS=ok; MOCK_NO_SUMS=""; MOCK_MISSING=""; MOCK_TAMPER=""; }

reset_net
net_run install_binary_release linux gnu
check_verified "SHA256SUMS and GitHub agree: verified, installed" 0 "Release checksum verified for latest release artifact ${BIN} (SHA256SUMS of v2.0.3 lists it; GitHub reports its digest)"
assert_eq "verified: the latest binary is installed" "$(installed_version)" "edamame_posture 2.0.3"

reset_net; MOCK_API=403
net_run install_binary_release linux gnu
check_verified "API refused (hosted runner, IP allow list): verified from SHA256SUMS" 0 "Release checksum verified for latest release artifact ${BIN} (SHA256SUMS of v2.0.3 lists it; the GitHub releases API did not answer)"

reset_net; MOCK_NO_SUMS="2.0.3"
net_run install_binary_release linux gnu
check_verified "no SHA256SUMS (a release before 2.0.2): verified from GitHub's digest" 0 "Release checksum verified for latest release artifact ${BIN} (v2.0.3 publishes no SHA256SUMS; GitHub reports its digest)"

reset_net; MOCK_SUMS=000
net_run install_binary_release linux gnu
check_verified "SHA256SUMS unreachable, GitHub's digest read: verified" 0 "(the SHA256SUMS of v2.0.3 could not be read; GitHub reports its digest)"

reset_net; MOCK_TAMPER=1
net_run install_binary_release linux gnu
check_verified "a download that matches neither: stops" 1 "ERROR]*Checksum verification failed for latest release artifact ${BIN}: the download's sha256 is "
assert_eq "a download that matches neither: nothing installed" "$(installed_version)" ""

reset_net; MOCK_TAMPER=1; MOCK_API=403
net_run install_binary_release linux gnu
check_verified "a download that does not match SHA256SUMS (API refused): stops" 1 "ERROR]*Checksum verification failed"

reset_net; MOCK_API=wrongdigest
net_run install_binary_release linux gnu
check_verified "SHA256SUMS and GitHub disagree: stops" 1 "ERROR]*publishes two different checksums for ${BIN}"
assert_eq "SHA256SUMS and GitHub disagree: nothing installed" "$(installed_version)" ""

for spec in "404:403:v2.0.3 publishes no SHA256SUMS; the GitHub releases API did not answer" \
            "unlisted:403:SHA256SUMS of v2.0.3 does not list it; the GitHub releases API did not answer" \
            "garbage:403:the SHA256SUMS of v2.0.3 could not be read; the GitHub releases API did not answer" \
            "403:000:the SHA256SUMS of v2.0.3 could not be read; the GitHub releases API did not answer" \
            "unlisted:nodigest:SHA256SUMS of v2.0.3 does not list it; the GitHub releases API reports no digest for it"; do
    reset_net
    MOCK_SUMS="${spec%%:*}"; rest="${spec#*:}"; MOCK_API="${rest%%:*}"; detail="${rest#*:}"
    net_run install_binary_release linux gnu
    check_verified "SHA256SUMS $MOCK_SUMS, API $MOCK_API: no checksum to check against, stops" 1 "ERROR]*Cannot verify ${BIN} of v2.0.3: ${detail}. Not installing"
    assert_eq "SHA256SUMS $MOCK_SUMS, API $MOCK_API: nothing installed" "$(installed_version)" ""
done

reset_net; MOCK_NO_SUMS="2.0.3"; MOCK_API=nodigest
net_run install_binary_release linux gnu
check_verified "a release that publishes no checksum at all: stops, and says so" 1 "ERROR]*Cannot verify ${BIN} of v2.0.3: v2.0.3 publishes no SHA256SUMS; the GitHub releases API reports no digest for it. Not installing a download that cannot be checked against the checksum its release publishes; that release is too old to publish one: install a later version."
assert_eq "no checksum published: nothing installed" "$(installed_version)" ""

reset_net; MOCK_MISSING="2.0.3"; MOCK_NO_SUMS="2.0.2"
net_run install_binary_release linux gnu
check_verified "the previous release (no SHA256SUMS, like 2.0.1): verified from GitHub's digest" 0 "Release checksum verified for previous release artifact edamame_posture-2.0.2-x86_64-unknown-linux-gnu (v2.0.2 publishes no SHA256SUMS; GitHub reports its digest)"
assert_eq "the previous release is installed" "$(installed_version)" "edamame_posture 2.0.2"

reset_net; MOCK_NO_SUMS="2.0.3"; MOCK_API=403
net_run install_binary_release windows "" fallback
check_verified "fallback mode, no checksum to check against: warns and returns 1 (Chocolatey next)" 1 "WARN]*Cannot verify edamame_posture-2.0.3-x86_64-pc-windows-msvc.exe of v2.0.3*RC=1 BINARY_INSTALL_ERROR=Cannot verify"
case "$NET_OUT" in *"[ERROR]"*) not_ok "fallback mode, no checksum: no [ERROR]" ;; *) ok "fallback mode, no checksum: no [ERROR]" ;; esac
reset_net; MOCK_TAMPER=1
net_run install_binary_release windows "" fallback
check_verified "fallback mode, a mismatch: stops (never falls back)" 1 "ERROR]*Checksum verification failed"

reset_net
net_run install_macos_via_pkg
check_verified "macOS PKG verified: installer runs it" 0 "Release checksum verified for .pkg artifact edamame-posture-macos-2.0.3.pkg (SHA256SUMS of v2.0.3 lists it; GitHub reports its digest)"
if grep -q '^installer ' "$MOCK_LOG"; then ok "macOS PKG verified: installer called"; else not_ok "macOS PKG verified: installer called"; fi
reset_net; MOCK_TAMPER=1
net_run install_macos_via_pkg
check_verified "macOS PKG that does not match: stops" 1 "ERROR]*Checksum verification failed for .pkg artifact edamame-posture-macos-2.0.3.pkg"
if grep -q '^installer ' "$MOCK_LOG"; then not_ok "macOS PKG that does not match: installer never runs"; else ok "macOS PKG that does not match: installer never runs"; fi
reset_net; MOCK_NO_SUMS="2.0.3"; MOCK_API=403
net_run install_macos_via_pkg
check_verified "macOS PKG with no checksum to check against: this path fails, with the reason" 1 "MACOS_PKG_ERROR=Cannot verify edamame-posture-macos-2.0.3.pkg of v2.0.3: v2.0.3 publishes no SHA256SUMS; the GitHub releases API did not answer."
if grep -q '^installer ' "$MOCK_LOG"; then not_ok "macOS PKG with no checksum: installer never runs"; else ok "macOS PKG with no checksum: installer never runs"; fi

# -- What may be started as root --
# A program that was on the host before the run is started only when it is the
# one the release publishes, or when root alone can have put it there. The
# stand-in notes every start in RAN_LOG.
RAN_LOG="$WORK/ran"
earlier_program() {
    mkdir -p "$1"
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\necho "edamame_posture 1.0.0"\n' "$RAN_LOG" > "$1/edamame_posture"
    chmod +x "$1/edamame_posture"
    : > "$RAN_LOG"
}
reset_net
earlier_program "$WORK/earlier"
# net_run empties its install directory: the program is put there by the case.
with_earlier() { cp "$WORK/earlier/edamame_posture" "$INSTALL_DIR/edamame_posture"; pkill() { :; }; PATH="$INSTALL_DIR:$PATH"; "$@"; }
net_run with_earlier install_binary_release linux gnu
check_verified "a binary that is not the release's: replaced by the verified download" 0 "Existing binary differs from release; refreshing with new binary."
assert_eq "a binary that is not the release's: it was never started" "$(cat "$RAN_LOG")" ""
assert_eq "a binary that is not the release's: the release's is installed" "$(installed_version)" "edamame_posture 2.0.3"

# only_root_can_change, on what every host has and on a directory of this run.
if [ "$(id -u)" -ne 0 ]; then
    if only_root_can_change "$WORK/earlier/edamame_posture"; then not_ok "a program of this account: not root's alone"; else ok "a program of this account: not root's alone"; fi
fi
if only_root_can_change "/bin/sh" || only_root_can_change "$(readlink -f /bin/sh 2>/dev/null)"; then ok "/bin/sh: root's alone"; else not_ok "/bin/sh: root's alone"; fi
if only_root_can_change "/tmp/none" || only_root_can_change "bin/sh" || only_root_can_change ""; then not_ok "a file that is not there, a relative path, no path: no"; else ok "a file that is not there, a relative path, no path: no"; fi
# The modes, with a stand-in for ls: owner, group and others of the file and
# of the directory above it.
mode_case() {
    ls() {
        case "$2" in
            /d/p) echo "$FILE_LINE" ;;
            /d) echo "$DIR_LINE" ;;
            /) echo "drwxr-xr-x 20 0 0 4096 Jan  1 00:00 /" ;;
        esac
    }
    FILE_LINE="$2"
    DIR_LINE="$3"
    if only_root_can_change /d/p; then _answer=yes; else _answer=no; fi
    unset -f ls
    assert_eq "root's alone, $1" "$_answer" "$4"
}
mode_case "0755 of root in 0755 of root" "-rwxr-xr-x 1 0 0 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 0 0 9 Jan  1 00:00 /d" yes
mode_case "0755 of root:staff in 0755 of root" "-rwxr-xr-x 1 0 50 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 0 50 9 Jan  1 00:00 /d" yes
mode_case "the file is another account's" "-rwxr-xr-x 1 1000 0 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 0 0 9 Jan  1 00:00 /d" no
mode_case "the file is writable by its group" "-rwxrwxr-x 1 0 0 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 0 0 9 Jan  1 00:00 /d" no
mode_case "the file is writable by all" "-rwxr-xrwx 1 0 0 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 0 0 9 Jan  1 00:00 /d" no
mode_case "the folder is another account's" "-rwxr-xr-x 1 0 0 9 Jan  1 00:00 /d/p" "drwxr-xr-x 2 1000 0 9 Jan  1 00:00 /d" no
mode_case "the folder is writable by its group" "-rwxr-xr-x 1 0 0 9 Jan  1 00:00 /d/p" "drwxrwsr-x 2 0 50 9 Jan  1 00:00 /d" no
mode_case "the folder is writable by all (sticky)" "-rwxr-xr-x 1 0 0 9 Jan  1 00:00 /d/p" "drwxrwxrwt 2 0 0 9 Jan  1 00:00 /d" no
mode_case "a symbolic link" "lrwxrwxrwx 1 0 0 9 Jan  1 00:00 /d/p -> /e" "drwxr-xr-x 2 0 0 9 Jan  1 00:00 /d" no

# binary_fit_for_root: the checksum decides first; Windows raises no rights.
only_root_can_change() { [ -n "${ROOTS_ALONE:-}" ]; }
fit_case() {
    PLATFORM="$2"
    ROOTS_ALONE="$3"
    if binary_fit_for_root "$WORK/earlier/edamame_posture" "$4"; then _answer=yes; else _answer=no; fi
    assert_eq "fit to be started as root, $1" "$_answer" "$5"
}
EARLIER_SUM="$(compute_sha256 "$WORK/earlier/edamame_posture")"
OTHER_SUM="0000000000000000000000000000000000000000000000000000000000000000"
fit_case "the release's checksum" linux "" "$EARLIER_SUM" yes
fit_case "another checksum, a folder others can change" linux "" "$OTHER_SUM" no
fit_case "no checksum, a folder others can change" linux-musl "" "" no
fit_case "no checksum, root's alone" linux 1 "" yes
fit_case "Windows" windows "" "" yes
if [ -x /usr/bin/codesign ]; then
    fit_case "macOS, a program EDAMAME did not sign" macos 1 "" no
fi
unset -f only_root_can_change
# shellcheck disable=SC1090
EDAMAME_INSTALL_SH_LIB=1 . "$INSTALL_SH"
set +e

# stop_existing_posture before this run has a program of its own: the one on
# PATH stops the daemon when it is fit, else the daemon is stopped by name.
stop_case() {
    : > "$RAN_LOG"
    (
        PATH="$WORK/earlier:$PATH"; SUDO=""; PLATFORM=linux; RESOLVED_BINARY_PATH=""; ARTIFACT_DIGEST="$1"
        pkill() { printf 'pkill %s\n' "$*" >> "$RAN_LOG"; }
        stop_existing_posture
    ) >/dev/null 2>&1
    sort "$RAN_LOG" | uniq | tr '\n' ';'
}
assert_eq "stopping the daemon: the program on PATH is the release's" "$(stop_case "$EARLIER_SUM")" "pkill -x edamame_posture;stop;"
if [ "$(id -u)" -ne 0 ]; then
    assert_eq "stopping the daemon: the program on PATH cannot be checked, it is not started" "$(stop_case "")" "pkill -x edamame_posture;"
fi

# -- A Linux there is no program for --
for _pair in "armv7:musl" "i686:musl" "riscv64:gnu"; do
    reset_net
    _arch="${_pair%%:*}"
    on_arch() { LINUX_ARCH_NORMALIZED="$_arch"; "$@"; }
    net_run on_arch install_binary_release linux "${_pair#*:}"
    check_verified "$_pair: stops and says there is none" 1 "ERROR]*There is no EDAMAME Posture for this computer: *${_arch}. Nothing was installed."
    assert_eq "$_pair: nothing is downloaded" "$(grep -c 'releases/download' "$MOCK_LOG")" "0"
done
# The glibc program needs Debian's libpcap.so.0.8: installed with it on the
# distributions the installer knows, taken as found on the others.
starts_case() {
    if (ID="$1"; eval "debian_libpcap_present() { return $2; }"; glibc_program_can_start); then echo glibc; else echo static; fi
}
for _id in ubuntu debian raspbian pop linuxmint elementary zorin; do
    assert_eq "$_id without libpcap yet: the glibc program" "$(starts_case "$_id" 1)" "glibc"
done
for _id in fedora rhel opensuse-leap arch kali; do
    assert_eq "$_id without libpcap.so.0.8: the static program" "$(starts_case "$_id" 1)" "static"
    assert_eq "$_id with libpcap.so.0.8: the glibc program, as before" "$(starts_case "$_id" 0)" "glibc"
done
if [ ! -e /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 ] && [ ! -e /usr/lib/aarch64-linux-gnu/libpcap.so.0.8 ]; then
    ldconfig() { printf '\tlibpcap.so.1 (libc6,x86-64) => /lib64/libpcap.so.1\n'; }
    assert_eq "libpcap.so.1 is not the name the program asks for" "$(debian_libpcap_present && echo yes || echo no)" "no"
fi
ldconfig() { printf '\tlibpcap.so.0.8 (libc6,x86-64) => /lib/x86_64-linux-gnu/libpcap.so.0.8\n'; }
assert_eq "libpcap.so.0.8 is" "$(debian_libpcap_present && echo yes || echo no)" "yes"
unset -f ldconfig

dir_case() { (PLATFORM="$1"; HOME="$2"; default_install_dir); }
_home="$(mktemp -d)"
assert_eq "linux: the program's folder" "$(dir_case linux "$_home")" "/usr/local/bin"
assert_eq "macos: the program's folder" "$(dir_case macos "$_home")" "/usr/local/bin"
assert_eq "the static program goes there too" "$(dir_case linux-musl "$_home")" "/usr/local/bin"
assert_eq "windows: the home folder" "$(dir_case windows "$_home")" "$_home"
: > "$_home/edamame_posture"
assert_eq "the static program an earlier run left in the home folder is replaced there" \
    "$(dir_case linux-musl "$_home")" "$_home"
rm "$_home/edamame_posture"
rmdir "$_home"

assert_eq "the two musl programs and the four glibc ones" \
    "$(for _pair in x86_64:musl aarch64:musl x86_64:gnu aarch64:gnu i686:gnu armv7:gnu; do determine_linux_suffix "${_pair%%:*}" "${_pair#*:}"; done | tr '\n' ' ')" \
    "x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf "

unset -f installer
PATH="$NET_SAVED_PATH"

# -- The binary a package manager installed wins over a stale copy on PATH --
# self-hosted-win-2 (Chocolatey 1.3.13 first on PATH) and linux-4 (a 2.0.2
# fallback in /usr/local/bin) verified and started the stale copy.
SHADOW_SAVED_PATH="$PATH"
mkdir -p "$WORK/shadow/stale" "$WORK/shadow/pkg"
printf '#!/bin/sh\necho stale\n' > "$WORK/shadow/stale/edamame_posture"
printf '#!/bin/sh\necho installed\n' > "$WORK/shadow/pkg/edamame_posture"
chmod +x "$WORK/shadow/stale/edamame_posture" "$WORK/shadow/pkg/edamame_posture"
PATH="$WORK/shadow/stale:$SHADOW_SAVED_PATH"
hash -r 2>/dev/null || true
assert_eq "installed binary: the package's own location, not the stale copy first on PATH" \
    "$(installed_binary_at "$WORK/shadow/pkg/edamame_posture")" "$WORK/shadow/pkg/edamame_posture"
assert_eq "installed binary: PATH only when the package's location is empty" \
    "$(installed_binary_at "$WORK/shadow/missing/edamame_posture")" "$WORK/shadow/stale/edamame_posture"
PATH="$SHADOW_SAVED_PATH"
hash -r 2>/dev/null || true

# The state file is sourced by the action: a Windows path must survive that
# (Chocolatey's install dir comes as C:\ProgramData\chocolatey on the runners).
# PATH holds only the programs write_state_file runs: its fallback to the
# edamame_posture found on PATH must find none, even on a host that has one
# installed (/usr/bin/edamame_posture on a runner).
mkdir -p "$WORK/state/bin"
STATE_SAVED_PATH="$PATH"
for tool in cat dirname mkdir tr; do
    tool_path=$(command -v "$tool")
    case $tool_path in
        /*) ln -s "$tool_path" "$WORK/state/bin/$tool" ;;
        *) not_ok "state file: $tool is a program on PATH (got [$tool_path])" ;;
    esac
done
PATH="$WORK/state/bin"
hash -r 2>/dev/null || true
STATE_FILE="$WORK/state/install_state"; STATE_FILE_WRITTEN=""
BINARY_PATH='C:\ProgramData\chocolatey/bin/edamame_posture.exe'
INSTALL_METHOD=chocolatey; INSTALLED_VIA_PACKAGE_MANAGER=true; BINARY_ALREADY_PRESENT=false; PLATFORM=windows
write_state_file
assert_eq "state file: a Windows binary path survives being sourced" \
    "$(binary_path=; . "$STATE_FILE"; printf '%s' "$binary_path")" "C:/ProgramData/chocolatey/bin/edamame_posture.exe"
PATH="$STATE_SAVED_PATH"
hash -r 2>/dev/null || true

# The lock of the service configuration. Everybody may write in its folder on
# Debian and Ubuntu: what somebody else left there is not followed, and a file
# of another user is good enough to lock on (root may not open it for writing).
flock() { return 0; }
EDAMAME_INSTALL_LOCK="$WORK/lock/install.lock"
lock_case() { # label, held, lines of warning
    _lc_said=$(acquire_install_lock 2>&1; printf 'held=%s' "$INSTALL_LOCK_HELD"; release_install_lock)
    assert_eq "install lock: $1" "${_lc_said##*held=} $(printf '%s' "$_lc_said" | grep -c 'is not a file')" "$2 $3"
}
lock_case "a new file" true 0
LOCK_BUSY=2
flock() { [ "$1" = "-n" ] || return 0; LOCK_BUSY=$((LOCK_BUSY - 1)); [ "$LOCK_BUSY" -lt 0 ]; }
sleep() { :; }
lock_case "another run holds it for a while" true 0
EDAMAME_INSTALL_LOCK_WAIT=1
assert_eq "install lock: another run keeps it" "$(acquire_install_lock | grep -c 'Timed out')" "1"
unset EDAMAME_INSTALL_LOCK_WAIT
unset -f sleep
flock() { return 0; }
assert_eq "install lock: the new file is not one everybody can write" "$(file_mode "$EDAMAME_INSTALL_LOCK")" "644"
chmod 444 "$EDAMAME_INSTALL_LOCK"
lock_case "a file this user cannot write" true 0
rm -f "$EDAMAME_INSTALL_LOCK"
ln -s "$WORK/lock/chosen" "$EDAMAME_INSTALL_LOCK"
lock_case "a link to a missing file" false 1
if [ -e "$WORK/lock/chosen" ]; then not_ok "install lock: a link is not followed"; else ok "install lock: a link is not followed"; fi
: >"$WORK/lock/chosen"
lock_case "a link to a file" false 1
rm -f "$EDAMAME_INSTALL_LOCK"
mkfifo "$EDAMAME_INSTALL_LOCK"
lock_case "a pipe" false 1
rm -f "$EDAMAME_INSTALL_LOCK"
unset -f flock

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
