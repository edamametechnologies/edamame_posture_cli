#!/bin/sh
# This script reads /etc/edamame_posture.conf and launches edamame_posture
# in foreground mode. Systemd will manage the lifecycle.

set -e

# Overridable for tests only (tests/installer/install_conf_test.sh); the
# systemd unit and the OpenRC script set neither.
CONF="${EDAMAME_POSTURE_CONF:-/etc/edamame_posture.conf}"
POSTURE_BIN="${EDAMAME_POSTURE_BIN:-/usr/bin/edamame_posture}"

if [ ! -f "$CONF" ]; then
  echo "Configuration file $CONF not found!"
  exit 1
fi

# Keys absent from the conf read as empty and fall back to their defaults
# below. An upgrade never rewrites an existing conf (the package creates it
# only when it is missing; up to 2.0.2 it was a dpkg conffile, and an
# installer-written one always counted as modified), so it never gains keys
# added after it was written -- llm_model, llm_base_url and the rest must work
# when missing.

# Extract a configuration value by key from a YAML-formatted file.
get_config_value() {
  # Same parser as install.sh's conf_yaml_value: a double-quoted value is read
  # up to its closing quote and unescaped (the installer escapes \ and "),
  # anything else loses a trailing " # comment".
  awk -v key="$1" '
    {
      line = $0
      sub(/^[ \t]+/, "", line)
      if (index(line, key ":") != 1) {
        next
      }
      v = substr(line, length(key) + 2)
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
    }
  ' "$CONF"
}

edamame_user="$(get_config_value "edamame_user")"
edamame_domain="$(get_config_value "edamame_domain")"
edamame_pin="$(get_config_value "edamame_pin")"
edamame_enrollment_token="$(get_config_value "edamame_enrollment_token")"
edamame_enrollment_token_file="$(get_config_value "edamame_enrollment_token_file")"
if [ -z "$edamame_enrollment_token" ] && [ -n "$edamame_enrollment_token_file" ] && [ -r "$edamame_enrollment_token_file" ]; then
  edamame_enrollment_token="$(head -n 1 "$edamame_enrollment_token_file" | tr -d '[:space:]')"
fi
edamame_device_id="$(get_config_value "edamame_device_id")"
start_lanscan="$(get_config_value "start_lanscan")"
start_capture="$(get_config_value "start_capture")"

# Network configuration
whitelist_name="$(get_config_value "whitelist_name")"
fail_on_whitelist="$(get_config_value "fail_on_whitelist")"
fail_on_blacklist="$(get_config_value "fail_on_blacklist")"
fail_on_findings="$(get_config_value "fail_on_findings")"
cancel_on_violation="$(get_config_value "cancel_on_violation")"
include_local_traffic="$(get_config_value "include_local_traffic")"

# Agent kill switch: off, warn or enforce for each trigger. Empty or absent
# (a conf written by an earlier version): the flag is not passed and the
# stored setting stays as it is.
agent_kill_switch_policy="$(get_config_value "agent_kill_switch_policy" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
agent_kill_switch_attacks="$(get_config_value "agent_kill_switch_attacks" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
for kill_switch_setting in "agent_kill_switch_policy:$agent_kill_switch_policy" "agent_kill_switch_attacks:$agent_kill_switch_attacks"; do
  case "$kill_switch_setting" in
    *:|*:off|*:warn|*:enforce|agent_kill_switch_policy:quarantine)
      ;;
    *)
      kill_switch_modes="off, warn, enforce"
      if [ "${kill_switch_setting%%:*}" = "agent_kill_switch_policy" ]; then
        kill_switch_modes="$kill_switch_modes, quarantine"
      fi
      echo "${kill_switch_setting%%:*} '${kill_switch_setting#*:}' in $CONF is not one of $kill_switch_modes"
      exit 1
      ;;
  esac
done

# Who names the network addresses. Empty or absent: the flag is not passed and
# the stored setting stays as it is.
name_lookup="$(get_config_value "name_lookup" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "$name_lookup" in
  ""|public|system|none)
    ;;
  *)
    echo "name_lookup '$name_lookup' in $CONF is not one of public, system, none"
    exit 1
    ;;
esac

# The usage statistics and the crash reports: on or off. Empty, absent or on:
# the flag is not passed, and the environment of the service or the stored
# setting decides.
usage_statistics="$(get_config_value "usage_statistics" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
crash_reports="$(get_config_value "crash_reports" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
for report_setting in "usage_statistics:$usage_statistics" "crash_reports:$crash_reports"; do
  case "${report_setting#*:}" in
    ""|on|true|yes|1|off|false|no|0)
      ;;
    *)
      echo "${report_setting%%:*} '${report_setting#*:}' in $CONF is not one of on, off"
      exit 1
      ;;
  esac
done

# The AI details shared with the EDAMAME Hub: a comma-separated list. Empty or
# absent: the flag is not passed and what is shared stays as it is.
export_ai_details="$(get_config_value "export_ai_details" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
ai_details_rest="${export_ai_details:+$export_ai_details,}"
while [ -n "$ai_details_rest" ]; do
  case "${ai_details_rest%%,*}" in
    agents|mcp|mcp_servers|programs|folders|secrets|findings)
      ;;
    *)
      echo "export_ai_details '$export_ai_details' in $CONF: '${ai_details_rest%%,*}' is not one of agents, mcp, programs, folders, secrets, findings"
      exit 1
      ;;
  esac
  ai_details_rest="${ai_details_rest#*,}"
done

# Agentic configuration
agentic_mode="$(get_config_value "agentic_mode")"
agentic_interval="$(get_config_value "agentic_interval")"
llm_api_key="$(get_config_value "llm_api_key")"
claude_api_key="$(get_config_value "claude_api_key")"
openai_api_key="$(get_config_value "openai_api_key")"
ollama_base_url="$(get_config_value "ollama_base_url")"
# Amazon Bedrock: the key works in the region it was created in, and the model
# (llm_model) is required, so the three together are its slot.
bedrock_api_key="$(get_config_value "bedrock_api_key")"
llm_region="$(get_config_value "llm_region")"
# Mistral AI: the key alone is its slot (llm_model is optional, the endpoint
# is Mistral's API).
mistral_api_key="$(get_config_value "mistral_api_key")"
# Optional overrides for the BYO providers (claude, openai, ollama): the model
# name and an alternative endpoint (an OpenAI-compatible gateway, a proxy).
# Mistral takes the model only.
llm_model="$(get_config_value "llm_model")"
llm_base_url="$(get_config_value "llm_base_url")"

# Unified notification configuration (preferred)
notification_provider="$(get_config_value "notification_provider")"
notification_slack_bot_token="$(get_config_value "notification_slack_bot_token")"
notification_slack_channel="$(get_config_value "notification_slack_channel")"
notification_telegram_bot_token="$(get_config_value "notification_telegram_bot_token")"
notification_telegram_chat_id="$(get_config_value "notification_telegram_chat_id")"

# Legacy notification configuration (kept for backward compatibility)
slack_bot_token="$(get_config_value "slack_bot_token")"
slack_actions_channel="$(get_config_value "slack_actions_channel")"
slack_escalations_channel="$(get_config_value "slack_escalations_channel")"
telegram_bot_token="$(get_config_value "telegram_bot_token")"
telegram_chat_id="$(get_config_value "telegram_chat_id")"

first_non_empty() {
  for value in "$@"; do
    if [ -n "$value" ]; then
      printf "%s" "$value"
      return
    fi
  done
}

# Set defaults
agentic_mode="${agentic_mode:-disabled}"
agentic_interval="${agentic_interval:-3600}"
notification_provider="${notification_provider:-auto}"
# Lowercase conversion using tr since ${var,,} is bash-specific
start_lanscan=$(echo "$start_lanscan" | tr '[:upper:]' '[:lower:]')
start_capture=$(echo "$start_capture" | tr '[:upper:]' '[:lower:]')
fail_on_whitelist=$(echo "$fail_on_whitelist" | tr '[:upper:]' '[:lower:]')
fail_on_blacklist=$(echo "$fail_on_blacklist" | tr '[:upper:]' '[:lower:]')
fail_on_findings=$(echo "$fail_on_findings" | tr '[:upper:]' '[:lower:]')
cancel_on_violation=$(echo "$cancel_on_violation" | tr '[:upper:]' '[:lower:]')
include_local_traffic=$(echo "$include_local_traffic" | tr '[:upper:]' '[:lower:]')
notification_provider=$(echo "$notification_provider" | tr '[:upper:]' '[:lower:]')

# Resolve unified + legacy notification values (new keys win).
effective_slack_bot_token="$(first_non_empty "$notification_slack_bot_token" "$slack_bot_token")"
effective_slack_actions_channel="$(first_non_empty "$slack_actions_channel" "$notification_slack_channel")"
effective_slack_escalations_channel="$(first_non_empty "$slack_escalations_channel" "$notification_slack_channel" "$effective_slack_actions_channel")"
effective_telegram_bot_token="$(first_non_empty "$notification_telegram_bot_token" "$telegram_bot_token")"
effective_telegram_chat_id="$(first_non_empty "$notification_telegram_chat_id" "$telegram_chat_id")"

case "$notification_provider" in
  ""|auto|both)
    ;;
  slack)
    effective_telegram_bot_token=""
    effective_telegram_chat_id=""
    ;;
  telegram)
    effective_slack_bot_token=""
    effective_slack_actions_channel=""
    effective_slack_escalations_channel=""
    ;;
  *)
    echo "Unknown notification_provider '$notification_provider', using auto"
    ;;
esac

# A provider named in the conf decides which credential slot is authoritative;
# when the conf names none, the first non-empty key wins (edamame > claude >
# openai > ollama > bedrock > mistral). Inferring the provider from key order alone mislabels an
# Anthropic key written to llm_api_key as the EDAMAME Portal provider.
configured_provider="$(get_config_value "agentic_provider")"
configured_provider=$(echo "$configured_provider" | tr '[:upper:]' '[:lower:]')

agentic_provider="none"
case "$configured_provider" in
  edamame)
    if [ -n "$llm_api_key" ]; then
      agentic_provider="edamame"
      export EDAMAME_LLM_API_KEY="$llm_api_key"
    fi
    ;;
  claude)
    if [ -n "$claude_api_key" ]; then
      agentic_provider="claude"
      export EDAMAME_LLM_API_KEY="$claude_api_key"
    fi
    ;;
  openai)
    if [ -n "$openai_api_key" ]; then
      agentic_provider="openai"
      export EDAMAME_LLM_API_KEY="$openai_api_key"
    fi
    ;;
  ollama)
    ollama_endpoint="$(first_non_empty "$ollama_base_url" "$llm_base_url")"
    if [ -n "$ollama_endpoint" ]; then
      agentic_provider="ollama"
      export EDAMAME_LLM_BASE_URL="$ollama_endpoint"
    fi
    ;;
  bedrock)
    if [ -n "$bedrock_api_key" ] && [ -n "$llm_region" ] && [ -n "$llm_model" ]; then
      agentic_provider="bedrock"
      export EDAMAME_LLM_API_KEY="$bedrock_api_key"
    fi
    ;;
  mistral)
    if [ -n "$mistral_api_key" ]; then
      agentic_provider="mistral"
      export EDAMAME_LLM_API_KEY="$mistral_api_key"
    fi
    ;;
esac

if [ "$agentic_provider" = "none" ] && [ -z "$configured_provider" ]; then
  if [ -n "$llm_api_key" ]; then
    agentic_provider="edamame"
    export EDAMAME_LLM_API_KEY="$llm_api_key"
  elif [ -n "$claude_api_key" ]; then
    agentic_provider="claude"
    export EDAMAME_LLM_API_KEY="$claude_api_key"
  elif [ -n "$openai_api_key" ]; then
    agentic_provider="openai"
    export EDAMAME_LLM_API_KEY="$openai_api_key"
  elif [ -n "$ollama_base_url" ]; then
    agentic_provider="ollama"
    export EDAMAME_LLM_BASE_URL="$ollama_base_url"
  elif [ -n "$bedrock_api_key" ] && [ -n "$llm_region" ] && [ -n "$llm_model" ]; then
    agentic_provider="bedrock"
    export EDAMAME_LLM_API_KEY="$bedrock_api_key"
  elif [ -n "$mistral_api_key" ]; then
    agentic_provider="mistral"
    export EDAMAME_LLM_API_KEY="$mistral_api_key"
  fi
fi

# Model / endpoint overrides for the BYO providers (the EDAMAME Portal picks
# its own model). Ollama's endpoint is its credential slot, set above.
case "$agentic_provider" in
  claude|openai|ollama)
    if [ -n "$llm_model" ]; then
      export EDAMAME_LLM_MODEL="$llm_model"
    fi
    if [ "$agentic_provider" != "ollama" ] && [ -n "$llm_base_url" ]; then
      export EDAMAME_LLM_BASE_URL="$llm_base_url"
    fi
    ;;
  bedrock)
    # The endpoint is the region's; llm_base_url does not apply.
    export EDAMAME_LLM_MODEL="$llm_model"
    export EDAMAME_LLM_REGION="$llm_region"
    ;;
  mistral)
    # The key goes to Mistral's API only; llm_base_url does not apply. Without
    # a model the daemon takes the default of the key's model list.
    if [ -n "$llm_model" ]; then
      export EDAMAME_LLM_MODEL="$llm_model"
    fi
    ;;
esac

if [ "$agentic_mode" = "off" ]; then
  # Turning protection off needs no provider or credential.
  echo "AI Assistant mode 'off': agentic protection will be turned off"
elif [ "$agentic_provider" = "ollama" ]; then
  echo "Using Ollama as LLM provider at: $EDAMAME_LLM_BASE_URL"
elif [ "$agentic_provider" != "none" ]; then
  echo "Using $agentic_provider as LLM provider"
elif [ "$agentic_mode" != "disabled" ]; then
  # Failing quietly here is what made a configured agentic install look healthy
  # while nothing was ever adjudicated: mode is set, no credential is, and the
  # block below simply omits every --agentic-* argument.
  if [ -n "$configured_provider" ]; then
    echo "WARNING: agentic_provider is '$configured_provider' but its credential slot"
    echo "WARNING: in $CONF is empty. Starting a different provider because some other"
    echo "WARNING: slot happens to be filled would contradict the configuration, so the"
    echo "WARNING: AI assistant stays disabled instead."
    case "$configured_provider" in
      edamame) echo "WARNING: set llm_api_key, or re-run the installer with EDAMAME_LLM_API_KEY exported." ;;
      claude)  echo "WARNING: set claude_api_key, or re-run the installer with --agentic-provider claude and EDAMAME_LLM_API_KEY exported." ;;
      openai)  echo "WARNING: set openai_api_key, or re-run the installer with --agentic-provider openai and EDAMAME_LLM_API_KEY exported." ;;
      ollama)  echo "WARNING: set ollama_base_url, or re-run the installer with --agentic-provider ollama and EDAMAME_LLM_BASE_URL exported." ;;
      bedrock) echo "WARNING: set bedrock_api_key, llm_region and llm_model, or re-run the installer with --agentic-provider bedrock, --llm-region and --llm-model, and EDAMAME_LLM_API_KEY exported." ;;
      mistral) echo "WARNING: set mistral_api_key, or re-run the installer with --agentic-provider mistral and EDAMAME_LLM_API_KEY exported." ;;
      *)       echo "WARNING: '$configured_provider' is not a known provider; use edamame, claude, openai, ollama, bedrock or mistral." ;;
    esac
  else
    echo "WARNING: agentic_mode is '$agentic_mode' but no LLM credential is set in $CONF."
    echo "WARNING: set llm_api_key (EDAMAME Portal), claude_api_key, openai_api_key,"
    echo "WARNING: ollama_base_url, bedrock_api_key or mistral_api_key there -- re-running the installer with"
    echo "WARNING: EDAMAME_LLM_API_KEY exported does it for you. The AI assistant"
    echo "WARNING: stays disabled and nothing is adjudicated until one is present."
  fi
fi

# Set unified notification environment variables if configured
if [ -n "$effective_slack_bot_token" ]; then
  export EDAMAME_AGENTIC_SLACK_BOT_TOKEN="$effective_slack_bot_token"
  # Legacy aliases kept for older builds/scripts.
  export EDAMAME_AGENTIC_WEBHOOK_ACTIONS_TOKEN="$effective_slack_bot_token"
  echo "Slack bot token configured"
fi

if [ -n "$effective_slack_actions_channel" ]; then
  export EDAMAME_AGENTIC_SLACK_ACTIONS_CHANNEL="$effective_slack_actions_channel"
  export EDAMAME_AGENTIC_WEBHOOK_ACTIONS_CHANNEL="$effective_slack_actions_channel"
  echo "Slack actions channel: $effective_slack_actions_channel"
fi

if [ -n "$effective_slack_escalations_channel" ]; then
  export EDAMAME_AGENTIC_SLACK_ESCALATIONS_CHANNEL="$effective_slack_escalations_channel"
  export EDAMAME_AGENTIC_WEBHOOK_ESCALATIONS_CHANNEL="$effective_slack_escalations_channel"
  echo "Slack escalations channel: $effective_slack_escalations_channel"
fi

if [ -n "$effective_telegram_bot_token" ] && [ -n "$effective_telegram_chat_id" ]; then
  export EDAMAME_TELEGRAM_BOT_TOKEN="$effective_telegram_bot_token"
  export EDAMAME_TELEGRAM_CHAT_ID="$effective_telegram_chat_id"
  echo "Telegram notifications configured (chat_id: $effective_telegram_chat_id)"
fi

# Build command arguments using set --
set -- foreground-start -v

# Add user/domain if configured. The PIN goes in the environment, never on
# the command line, where any account can read it (ps, /proc/<pid>/cmdline).
if [ -n "$edamame_user" ] && [ -n "$edamame_domain" ] && [ -n "$edamame_pin" ]; then
  set -- "$@" --user "$edamame_user" --domain "$edamame_domain"
  export EDAMAME_PIN="$edamame_pin"
  echo "Starting in connected mode:"
  echo "  User: $edamame_user"
  echo "  Domain: $edamame_domain"
  
  # Add device ID if configured
  if [ -n "$edamame_device_id" ]; then
    set -- "$@" --device-id "$edamame_device_id"
    echo "  Device ID: $edamame_device_id"
  fi
elif [ -n "$edamame_user" ] && [ -n "$edamame_domain" ] && [ -n "$edamame_enrollment_token" ]; then
  # Hub enrollment token (MDM): environment only, never the command line.
  set -- "$@" --user "$edamame_user" --domain "$edamame_domain"
  export EDAMAME_ENROLLMENT_TOKEN="$edamame_enrollment_token"
  echo "Starting in connected mode (Hub enrollment token):"
  echo "  User: $edamame_user"
  echo "  Domain: $edamame_domain"
  if [ -n "$edamame_device_id" ]; then
    set -- "$@" --device-id "$edamame_device_id"
    echo "  Device ID: $edamame_device_id"
  fi
else
  echo "Starting in disconnected mode (user/domain/pin not configured)"
fi

# Add agentic configuration if not disabled
if [ "$agentic_mode" = "off" ]; then
  set -- "$@" --agentic-mode off
  echo "AI Assistant: off (Assistant, attack pattern and divergence detection)"
elif [ "$agentic_mode" != "disabled" ] && [ "$agentic_provider" != "none" ]; then
  set -- "$@" --agentic-mode "$agentic_mode"
  set -- "$@" --agentic-provider "$agentic_provider"
  set -- "$@" --agentic-interval "$agentic_interval"
  echo "AI Assistant enabled:"
  echo "  Mode: $agentic_mode"
  echo "  Provider: $agentic_provider"
  echo "  Interval: ${agentic_interval}s"
fi

# Network monitoring flags
if [ "$start_lanscan" = "true" ]; then
  set -- "$@" --network-scan
  echo "LAN scan enabled via configuration"
fi

if [ "$start_capture" = "true" ]; then
  set -- "$@" --packet-capture
  echo "Packet capture enabled via configuration"
fi

# Whitelist configuration
if [ -n "$whitelist_name" ]; then
  set -- "$@" --whitelist "$whitelist_name"
  echo "Whitelist: $whitelist_name"
fi

if [ "$fail_on_whitelist" = "true" ]; then
  set -- "$@" --fail-on-whitelist
  echo "Fail on whitelist violations: enabled"
fi

if [ "$fail_on_blacklist" = "true" ]; then
  set -- "$@" --fail-on-blacklist
  echo "Fail on blacklist matches: enabled"
fi

if [ "$fail_on_findings" = "true" ]; then
  set -- "$@" --fail-on-findings
  echo "Fail on vulnerability findings: enabled"
fi

# Violation handling
if [ "$cancel_on_violation" = "true" ]; then
  set -- "$@" --cancel-on-violation
  echo "Cancel on violation: enabled"
fi

if [ "$include_local_traffic" = "true" ]; then
  set -- "$@" --include-local-traffic
  echo "Include local traffic: enabled"
fi

# Agent kill switch: stops an agent's own processes, the daemon goes on
# (cancel_on_violation cancels the pipeline instead; both can be set).
if [ -n "$agent_kill_switch_policy" ]; then
  set -- "$@" --agent-kill-switch-policy "$agent_kill_switch_policy"
  echo "Agent kill switch, AI policy: $agent_kill_switch_policy"
fi

if [ -n "$agent_kill_switch_attacks" ]; then
  set -- "$@" --agent-kill-switch-attacks "$agent_kill_switch_attacks"
  echo "Agent kill switch, attack patterns: $agent_kill_switch_attacks"
fi

if [ -n "$name_lookup" ]; then
  set -- "$@" --name-lookup "$name_lookup"
  echo "Names of network addresses: $name_lookup"
fi

case "$usage_statistics" in
  off|false|no|0)
    set -- "$@" --no-usage-statistics
    echo "Usage statistics: off"
    ;;
esac

case "$crash_reports" in
  off|false|no|0)
    set -- "$@" --no-crash-reports
    echo "Crash reports: off"
    ;;
esac

if [ -n "$export_ai_details" ]; then
  set -- "$@" --export-ai-details "$export_ai_details"
  echo "AI details shared with the Hub: $export_ai_details"
fi

echo "Starting edamame_posture service..."

# Never run the daemon with / as its working directory. In CI mode the
# file-integrity monitor falls back to the current directory as a recursive
# watch root when no workspace variable is set; a recursive watch of / walks
# /proc and /sys forever and grows the process without bound (17-24 GB RSS in
# 6-8 h on the Azure runners, 2026-09-03). The systemd unit sets
# WorkingDirectory as well; this covers OpenRC and manual launches.
state_dir="/var/lib/edamame_posture"
if mkdir -p "$state_dir" 2>/dev/null && cd "$state_dir" 2>/dev/null; then
  :
elif cd /var/tmp 2>/dev/null; then
  :
fi

# Execute the main binary in foreground mode (systemd manages daemonization)
exec "$POSTURE_BIN" "$@"