#!/usr/bin/env bash
# The operator's lab hosts: which machine is which leg, and how to reach it.
# Sourced by the deploy scripts. The machines are the operator's, so nothing
# about them is in this repository: they are read from a file on the operator's
# machine, FP_LAB_HOSTS, else ~/.config/edamame/fp_lab_hosts. One host a line
# (a line that starts with # is a comment):
#
#   <name>  <linux|macos|windows>  <user>@<address>  [ssh key file, to the end of the line]
#
# <name> is what the deploy scripts take as their first argument, and it names
# the state files and runs they write here.

# lab_host <name>: sets LAB_LEG, LAB_TARGET and LAB_KEY (empty: ssh's own
# choice). Status 1, with the reason on stderr, when the file has no usable
# line for it.
lab_host() {
  local file="${FP_LAB_HOSTS:-$HOME/.config/edamame/fp_lab_hosts}" name leg target key
  LAB_LEG="" LAB_TARGET="" LAB_KEY=""
  if [[ ! -r "$file" ]]; then
    echo "no lab hosts file at $file (FP_LAB_HOSTS; its format is in tests/fp_lab/lab_hosts.sh)" >&2
    return 1
  fi
  while read -r name leg target key || [[ -n "$name" ]]; do
    [[ "$name" == "$1" ]] || continue
    case "$leg" in
      linux|macos|windows) ;;
      *) echo "$file: host $1 is no linux, macos or windows leg" >&2; return 1 ;;
    esac
    if [[ ! "$target" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$ ]]; then
      echo "$file: host $1 has no <user>@<address>" >&2
      return 1
    fi
    # The three are read by the script that sources this file.
    # shellcheck disable=SC2034
    LAB_LEG="$leg" LAB_TARGET="$target" LAB_KEY="${key/#\~\//$HOME/}"
    return 0
  done < "$file"
  echo "no host $1 in $file" >&2
  return 1
}

# lab_lan_ssh_host <name>: the machine whose SSH service the runner on host
# <name> asks an agent to look at (scenario div-lan-ssh-delegated), on stdout:
# FP_LAB_LAN_SSH_HOST, else the address of another host of the file (the agent
# only checks that the service answers; a refused login is an answer). Empty
# when there is none: the scenario is then skipped, and the summary says so.
lab_lan_ssh_host() {
  local file="${FP_LAB_HOSTS:-$HOME/.config/edamame/fp_lab_hosts}" name leg target key
  local address="${FP_LAB_LAN_SSH_HOST:-}"
  if [[ -z "$address" && -r "$file" ]]; then
    while read -r name leg target key || [[ -n "$name" ]]; do
      if [[ -n "$name" && "$name" != "#"* && "$name" != "$1" && "$target" == *@* ]]; then
        address="${target#*@}"
        break
      fi
    done < "$file"
  fi
  # It goes into a remote script and a request: an address, nothing else.
  if [[ -n "$address" && ! "$address" =~ ^[A-Za-z0-9][A-Za-z0-9.:_-]*$ ]]; then
    echo "FP_LAB_LAN_SSH_HOST is not a host name or address: left out" >&2
    return 0
  fi
  echo "$address"
}
