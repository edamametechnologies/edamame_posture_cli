#!/usr/bin/env bash
# Upload a release build's debug files to Sentry.
#
# Sentry names the frames of a crash or a hang only with the debug files of
# the build that sent them, matched by debug id: dSYMs on Apple platforms,
# PDBs and the PE binaries on Windows, the ELF binaries (their symbol tables)
# on Linux. This repository builds posture, which reports through the core.
#
# Usage: upload_debug_symbols.sh <path>...
#   A path is a file or a directory searched recursively: a .dSYM bundle, a
#   binary, a PDB, a build's output folder, a .zip of them.
#   sentry-cli keeps the debug files among them and skips everything else.
#
# Environment:
#   SENTRY_AUTH_TOKEN  a token that can upload debug files (org:ci scope).
#                      Without it the script warns and uploads nothing.
#   SENTRY_ORG         default edamame-technologies.
#   SENTRY_PROJECTS    space-separated project slugs, default
#                      "edamame-core": the project the Rust core reports
#                      to, in posture as in the app.
#   SENTRY_DRY_RUN     1: find and check the debug files, upload nothing
#                      (sentry-cli --no-upload).
#   SENTRY_UPLOAD_TIMEOUT  seconds one project's upload may take before it is
#                      stopped, default 900. The download of sentry-cli stops
#                      after 300 s.
#
# sentry-cli is a pinned release, checked against its SHA-256 before it runs.
#
# Never fails its caller: a release goes on without symbols, and says so (a
# GitHub Actions warning annotation when run there).

SENTRY_CLI_VERSION="3.8.2"
UPLOAD_TIMEOUT="${SENTRY_UPLOAD_TIMEOUT:-900}"

warn() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::warning::$*"
  else
    echo "warning: $*" >&2
  fi
}

# Runs "$@" and stops it after $1 seconds (TERM, then KILL 10 s later): a
# stalled connection must not hold the release. Returns the command's status.
run_limited() {
  local limit="$1"
  shift
  "$@" &
  local pid=$!
  (
    trap 'kill "$timer" 2>/dev/null; exit 0' TERM
    sleep "$limit" &
    timer=$!
    wait "$timer"
    echo "stopping after ${limit}s: $1" >&2
    kill -TERM "$pid" 2>/dev/null
    sleep 10
    kill -KILL "$pid" 2>/dev/null
  ) &
  local watchdog=$!
  wait "$pid"
  local rc=$?
  kill -TERM "$watchdog" 2>/dev/null
  wait "$watchdog" 2>/dev/null
  return "$rc"
}

if [ -z "${SENTRY_AUTH_TOKEN:-}" ]; then
  warn "SENTRY_AUTH_TOKEN is not set: debug files not uploaded to Sentry"
  exit 0
fi

paths=()
for path in "$@"; do
  if [ -e "$path" ]; then
    paths+=("$path")
  fi
done
if [ "${#paths[@]}" -eq 0 ]; then
  warn "no debug files found to upload to Sentry (looked in: $*)"
  exit 0
fi

# The release asset for this runner, and its SHA-256 from the release's
# published digests.
case "$(uname -s)-$(uname -m)" in
  Darwin-*)
    asset="sentry-cli-Darwin-universal"
    sha256="2d1b118fa46960ba5e8e0cca9a6e197366905776a0ddc5a89c7d05a3908b77db" ;;
  Linux-x86_64)
    asset="sentry-cli-Linux-x86_64"
    sha256="c958865f9d4000183509ea21b1f04925d5390de6d8d87386b9e69f2b305070c3" ;;
  Linux-aarch64 | Linux-arm64)
    asset="sentry-cli-Linux-aarch64"
    sha256="b6e49fca868a36d20da2ada1832a0ce2f9ac7012c128207518b09d6b6c991f4d" ;;
  MINGW*-x86_64 | MSYS*-x86_64 | CYGWIN*-x86_64)
    asset="sentry-cli-Windows-x86_64.exe"
    sha256="50009f23c49d6e9ff7624204c7035855303b49c5e326708ee783c1fdf783ac83" ;;
  *)
    warn "no sentry-cli build for $(uname -s) $(uname -m): debug files not uploaded to Sentry"
    exit 0 ;;
esac

tool_dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sentry-cli-${SENTRY_CLI_VERSION}"
cli="${tool_dir}/${asset}"
if [ ! -x "$cli" ]; then
  mkdir -p "$tool_dir"
  if ! curl -sSfL --retry 3 --connect-timeout 30 --max-time 300 -o "${cli}.download" \
    "https://github.com/getsentry/sentry-cli/releases/download/${SENTRY_CLI_VERSION}/${asset}"; then
    warn "sentry-cli ${SENTRY_CLI_VERSION} could not be downloaded: debug files not uploaded to Sentry"
    exit 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "${cli}.download" | awk '{print $1}')
  else
    actual=$(shasum -a 256 "${cli}.download" | awk '{print $1}')
  fi
  if [ "$actual" != "$sha256" ]; then
    rm -f "${cli}.download"
    warn "sentry-cli ${SENTRY_CLI_VERSION} does not match its published SHA-256: debug files not uploaded to Sentry"
    exit 0
  fi
  chmod +x "${cli}.download"
  mv "${cli}.download" "$cli"
fi

dry_run=()
if [ "${SENTRY_DRY_RUN:-}" = "1" ]; then
  dry_run=(--no-upload)
fi
for project in ${SENTRY_PROJECTS:-edamame-core}; do
  if run_limited "$UPLOAD_TIMEOUT" "$cli" debug-files upload "${dry_run[@]}" \
    --org "${SENTRY_ORG:-edamame-technologies}" \
    --project "$project" \
    "${paths[@]}"; then
    echo "Debug files uploaded to Sentry project ${project} from: ${paths[*]}"
  else
    warn "the Sentry debug file upload to ${project} failed: crashes and hangs of this build stay unsymbolicated there"
  fi
done
exit 0
