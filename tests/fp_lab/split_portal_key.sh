#!/usr/bin/env bash
# split_portal_key.sh -- take the Portal key out of an environment file, into a
# file that a lab's posture daemon reads itself (EDAMAME_LLM_API_KEY_FILE), so
# that the key is not in the daemon's environment.
#
#   split_portal_key.sh <environment-file> <folder>
#
# Writes, readable by this account alone (posture refuses anything wider):
#   <folder>/portal.key    the value of the last EDAMAME_LLM_API_KEY line, when
#                          it has one; an earlier file is removed otherwise
#   <folder>/posture.env   every other line, as it is
#
# Prints whether there was a key, never the key. Runs on the lab host as root
# (deploy_owned_posture.sh `start`) and on this Mac as root (window_root.sh).
set -euo pipefail

from="${1:?environment file}"; to="${2:?folder}"
umask 077
key_line='^[[:space:]]*(export[[:space:]]+)?EDAMAME_LLM_API_KEY='

# Made anew each time: a file already there would keep its mode, and a link
# would be written through.
rm -f "$to/portal.key" "$to/posture.env"

value=$(sed -nE "s/$key_line//p" "$from" | tail -n 1 | tr -d '\r')
value="${value%\"}"; value="${value#\"}"; value="${value%\'}"; value="${value#\'}"
if [[ -n "$value" ]]; then
  # A builtin: the key is in no command line.
  printf '%s\n' "$value" > "$to/portal.key"
  echo "Portal key: set (not shown)"
else
  echo "Portal key: none in $from"
fi
sed -E "/$key_line/d" "$from" > "$to/posture.env"
