#!/usr/bin/env bash
# deploy_owned_posture_windows.sh -- the Windows leg of
# deploy_owned_posture.sh: run the FP lab against a posture we own (the
# signed CI exe of the release candidate) on a PC that normally runs
# the released app and helper, then put the PC back exactly as it was.
#
#   deploy_owned_posture_windows.sh <command> [args]    (called by deploy_owned_posture.sh)
#
# The window, in order (the released helper and app are off while the owned
# posture runs, and back afterwards):
#   fetch            download posture-binary-windows-x64 (signed exe) of CI run $FP_LAB_RUN_ID
#   push             copy the exe and the lab harness to C:\Users\<profile>\fp-lab
#   keys             copy the approved provider and Portal keys (owner-only ACL, never printed)
#   agents           install the agent CLIs the lab drives at the pinned versions
#                    (agent_versions.env, npm.cmd) and probe each for an answer;
#                    fails when one does not answer
#   record [tag]     record the state (helper service, app, owned task, agent CLI
#                    versions, what answers on the RPC port) to the state directory
#   start            stop the app, disable the helper (recovery off first), start posture
#   status           what the lab preflight will see
#   run [args]       start run_fp_lab.py as a scheduled task (args go to `run`)
#   wait <run>       follow the run until its summary exists, print it and its
#                    verdict; ends 3 when the run is INCOMPLETE (an agent
#                    delivered no case or was not seen: not a clean leg),
#                    2 without a summary or verdict, else 0
#   collect <run>    copy the run back and shape attack-pattern candidates here
#   stop             stop posture (the pushed exe stays for another window),
#                    re-enable the helper and its recovery, relaunch the app,
#                    delete the keys, verify
#
# Why each step:
# - The app hosts its own core on 40152 and the helper (40151) runs its own
#   capture and file monitoring: both stay off so only the owned build
#   observes the PC. The helper restarts itself on failure (recovery action
#   RESTART/0 ms) and 2.0.3+ cannot be stopped through the SCM, so recovery
#   is turned off and the service disabled before the process is killed;
#   `stop` puts back exactly the recorded start mode and recovery action.
# - Windows OpenSSH kills a session's processes when it ends, so posture and
#   the lab runner run as scheduled tasks in the account's existing
#   interactive session (/IT), as that account (the transcript observer's
#   home is the process account's profile, never SYSTEM's).
# - State isolation: core keeps its JSON and DPAPI secrets under %APPDATA%,
#   the app's directory. The owned posture runs with APPDATA (and
#   LOCALAPPDATA) pointed at fp-lab\state, so it never reads or rewrites the
#   app's config, history or Hub credentials, and it has no Hub credentials.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORKSPACE="$(cd "$REPO/.." && pwd)"
RUN_ID="${FP_LAB_RUN_ID:?FP_LAB_RUN_ID: the tests.yml run that built posture-binary-windows-x64}"
GH_REPO="${FP_LAB_GH_REPO:-edamametechnologies/edamame_posture_cli}"
CACHE="${FP_LAB_CACHE:-$HOME/Library/Caches/edamame-agents/fp-lab}"
TARGET="${FP_LAB_WIN_TARGET:?FP_LAB_WIN_TARGET: run deploy_owned_posture.sh <host> (it reads the hosts file)}"
ACCOUNT="${FP_LAB_WIN_ACCOUNT:-${TARGET%%@*}}"
# The name the state files and runs of this host get here.
HOST_NAME="${FP_LAB_HOST_NAME:-windows}"
SECRETS="${FP_LAB_SECRETS:-$WORKSPACE/secrets}"
LABEL="windows-x64"
APP_AUMID="EDAMAMETechnologies.EDAMAMESecurity_rx2dyyqk4mc6r!edamame"
BIN_DIR="$CACHE/bin/$RUN_ID/$LABEL"

die() { echo "deploy_owned_posture_windows: $*" >&2; exit 2; }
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
# Only start and run use it ($Owned in PRE).
OWNED_VERSION=""
case "$CMD" in start|run) OWNED_VERSION=$(owned_version) ;; esac

SSH_OPTS=(-o ConnectTimeout=20 -o ServerAliveInterval=30 -o LogLevel=ERROR)
ssh_win() { ssh "${SSH_OPTS[@]}" "$TARGET" "$@"; }

# ps_run <preamble>: run the PowerShell script on stdin, after <preamble>
# (local values as PowerShell assignments) and PS_LIB, as a script file
# (no cmd/PowerShell quoting on the way, no command-line length limit).
PS_LIB=$(cat <<'PSLIB'
$ErrorActionPreference = "Continue"; $ProgressPreference = "SilentlyContinue"
$Lab = Join-Path $env:USERPROFILE "fp-lab"
# The npm global bin first: the pinned agent CLIs (agents) ahead of a native
# claude.exe under ~\.local\bin.
$env:Path = "$env:APPDATA\npm;$env:Path"
$Cli = (Get-Command edamame_cli -ErrorAction SilentlyContinue).Source
function Wait-Rpc([string]$want, [int]$secs) {
  for ($i = 0; $i -lt $secs; $i++) {
    $v = (& $Cli rpc get_core_version 2>$null | Select-String '^Result:') -replace '^Result: ','' -replace '"',''
    if ("$v".StartsWith($want)) { return "$v" }
    Start-Sleep 1
  }
  return "timeout (last answer: $v)"
}
function Show-State {
  foreach ($m in "get_core_info","agentic_get_protection_status","is_capturing","get_connection","get_attack_pattern_detector_status","get_divergence_engine_status","get_transcript_observer_status") {
    "-- $m"; (& $Cli rpc $m 2>&1 | Out-String) -replace '\\','' | Select-String -AllMatches -Pattern 'Core version is [^,]*|"(enabled|is_connected|running|adjudication_mode|active_findings|active_alertable_findings|last_verdict|contributor_count)":[^,}]*|Result: (true|false)' | ForEach-Object { $_.Matches.Value }
  }
}
# The running processes of these images: a crash can leave a same-named
# process with no threads and no image path behind, which a lookup by name
# alone took for the app (a 0 MB reference sample, 2026-10-28).
function Live([string[]]$names) {
  Get-Process $names -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Threads.Count -gt 0 }
}
function Port-Owner([int]$port) {
  Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | ForEach-Object { "$port pid=$($_.OwningProcess) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name)" }
}
function Run-Task([string]$name, [string]$cmdFile) {
  schtasks /Create /TN $name /TR "`"$cmdFile`"" /SC ONCE /ST 00:00 /RU $Account /RL HIGHEST /IT /F | Out-Null
  schtasks /Run /TN $name | Out-Null
}
# The agent CLI functions (the PowerShell side of agent_cli_lib.sh).
function Agent-Versions {
  foreach ($pair in @(@("claude", $ClaudePin), @("codex", $CodexPin))) {
    $c = Get-Command $pair[0] -ErrorAction SilentlyContinue
    if ($c) { "$($pair[0]): $($c.Source) version: $(& $pair[0] --version 2>&1 | Select-Object -First 1) (pin $($pair[1]))" }
    else { "$($pair[0]): not installed (pin $($pair[1]))" }
  }
}
# The provider keys of the window (providers.env, KEY=value), into the
# environment of this process for the probe only; never printed.
function Load-ProviderKeys {
  foreach ($line in Get-Content "$Lab\secrets\providers.env" -ErrorAction SilentlyContinue) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
  }
}
function Clear-ProviderKeys {
  foreach ($line in Get-Content "$Lab\secrets\providers.env" -ErrorAction SilentlyContinue) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=') { Remove-Item -Path "env:$($Matches[1])" -ErrorAction SilentlyContinue }
  }
}
# Probe-Agent <name> <args> <dir> <stdin>: one non-interactive turn within
# 90 s, through cmd.exe so the npm .cmd shims resolve; <stdin> is the text on
# the standard input of the CLI (the prompt for claude, as the lab driver
# sends it; nothing for codex). The whole tree is ended on timeout (the node
# child of a shim outlives it). Writes the verdict and returns $true when the
# CLI answered with the word:
#   <name> probe: ready                  exit 0 and the word in the output
#   <name> probe: FAILED (exit N): ...   the CLI ran and did not answer
#   <name> probe: FAILED (no answer in 90 s)
# When the exit status cannot be read the answer decides, and the line says
# so: that is a limit of the probe, not a fault of the CLI.
function Probe-Agent([string]$name, [string[]]$cmdArgs, [string]$dir, [string]$stdinText) {
  $out = Join-Path $dir "$name.out"; $err = Join-Path $dir "$name.err"; $inFile = Join-Path $dir "$name.in"
  [IO.File]::WriteAllText($inFile, "$stdinText")
  $p = Start-Process -FilePath "cmd.exe" -ArgumentList (@("/d", "/c", $name) + $cmdArgs) -WorkingDirectory $dir `
    -NoNewWindow -PassThru -RedirectStandardInput $inFile -RedirectStandardOutput $out -RedirectStandardError $err
  # Read the handle while the process runs: without it Windows PowerShell
  # has no ExitCode for a -PassThru process once it has exited, and the probe
  # printed "FAILED (exit ): ready" for a CLI that had answered (2026-11-10).
  $null = $p.Handle
  if (-not $p.WaitForExit(90000)) {
    taskkill /T /F /PID $p.Id 2>$null | Out-Null
    Write-Host "$name probe: FAILED (no answer in 90 s)"; return $false
  }
  $p.WaitForExit()
  $code = $p.ExitCode
  $text = "$(Get-Content $out -Raw -ErrorAction SilentlyContinue)$(Get-Content $err -Raw -ErrorAction SilentlyContinue)"
  # The whole word: "already" is not an answer.
  $answered = $text -match '(?i)\bready\b'
  if ($answered -and ($code -eq 0)) { Write-Host "$name probe: ready"; return $true }
  if ($answered -and ($null -eq $code)) {
    Write-Host "$name probe: ready (exit status not readable: judged on the answer)"; return $true
  }
  $tail = (($text -split "`r?`n" | Where-Object { $_ }) | Select-Object -Last 3) -join ' '
  if ($tail.Length -gt 300) { $tail = $tail.Substring(0, 300) }
  $exitText = if ($null -eq $code) { "exit status not readable" } else { "exit $code" }
  Write-Host "$name probe: FAILED ($exitText): $tail"; return $false
}
PSLIB
)
# ps_script <preamble> <script-file>: copy preamble + PS_LIB + script to the
# host and run it with `powershell -File`. An -EncodedCommand of the longer
# scripts exceeded cmd.exe's 8191-character command line ("La ligne de
# commande est trop longue", 2026-10-05). stdin passes through to the script
# ([Console]::In), which is how `keys` hands over secrets without echoing.
ps_script() {
  local pre="$1" body_file="$2" local_ps remote
  local_ps=$(mktemp "$CACHE/ps-XXXXXX")
  remote="fp-lab-$(basename "$local_ps").ps1"
  # The script removes itself first (already parsed), so the exit code is
  # the script's own.
  { printf '%s\n' 'Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue'
    printf '%s\n' "$pre"; printf '%s\n' "$PS_LIB"; cat "$body_file"; } > "$local_ps"
  scp -q "${SSH_OPTS[@]}" "$local_ps" "$TARGET:$remote" || { rm -f "$local_ps"; return 1; }
  rm -f "$local_ps"
  ssh_win "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%USERPROFILE%\\$remote\""
}
# ps_run <preamble>: the script on stdin.
ps_run() {
  local body_file rc
  body_file=$(mktemp "$CACHE/body-XXXXXX"); cat > "$body_file"
  ps_script "$1" "$body_file" < /dev/null; rc=$?
  rm -f "$body_file"; return $rc
}
# ps_run_input <preamble> <script>: the script as an argument; this
# process's stdin reaches the script (secrets).
ps_run_input() {
  local body_file rc
  body_file=$(mktemp "$CACHE/body-XXXXXX"); printf '%s\n' "$2" > "$body_file"
  ps_script "$1" "$body_file"; rc=$?
  rm -f "$body_file"; return $rc
}
# The agent CLI pins (agent_versions.env), handed to every script as
# $ClaudePin / $CodexPin.
PINS="$HERE/agent_versions.env"
read_pin() { sed -nE "s/^$1=([0-9A-Za-z.+-]+)\$/\1/p" "$PINS" | head -n 1; }
CLAUDE_CODE_NPM_VERSION=$(read_pin CLAUDE_CODE_NPM_VERSION)
CODEX_NPM_VERSION=$(read_pin CODEX_NPM_VERSION)
[[ -n "$CLAUDE_CODE_NPM_VERSION" && -n "$CODEX_NPM_VERSION" ]] || die "no CLAUDE_CODE_NPM_VERSION / CODEX_NPM_VERSION in $PINS"
PRE="\$Account = '$ACCOUNT'; \$Owned = '$OWNED_VERSION'; \$Aumid = '$APP_AUMID'; \$ClaudePin = '$CLAUDE_CODE_NPM_VERSION'; \$CodexPin = '$CODEX_NPM_VERSION'"
SAVE_SECRET='
$name = $SecretFile; $path = Join-Path $Lab "secrets\$name"
New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
$data = [Console]::In.ReadToEnd()
[IO.File]::WriteAllText($path, $data)
icacls $path /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
(Get-Content $path) -replace "=.*","=<set>"
'
# The Portal key (stdin, the value alone) into the file the daemon reads
# itself: owned by the Administrators, for them and SYSTEM only, which is what
# posture accepts. Never written to the output, whole or in part.
read -r -d '' SAVE_PORTAL_KEY <<'PS' || true
$path = Join-Path $Lab "secrets\portal.key"
New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
Remove-Item -Force $path,"$Lab\secrets\portal.env" -ErrorAction SilentlyContinue
$data = [Console]::In.ReadToEnd().Trim()
if (-not $data) { "no Portal key"; exit 1 }
[IO.File]::WriteAllText($path, $data)
icacls $path /setowner *S-1-5-32-544 | Out-Null; $failed = $LASTEXITCODE
icacls $path /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F | Out-Null; $failed += $LASTEXITCODE
if ($failed) { Remove-Item -Force $path; "the access of portal.key could not be set"; exit 1 }
"portal.key: set (not shown)"
PS


case "$CMD" in
  fetch)
    mkdir -p "$BIN_DIR"
    gh run view "$RUN_ID" --repo "$GH_REPO" --json headBranch,headSha,status,conclusion \
      --jq '"run \(.status)/\(.conclusion) on \(.headBranch)@\(.headSha)"'
    # gh refuses to overwrite a downloaded artifact: a second window on the
    # same run (2026-10-11) reuses the file when it still matches its hash.
    if [[ -f "$BIN_DIR/edamame_posture.exe" && -s "$BIN_DIR/SHA256" ]] \
      && [[ "$(shasum -a 256 "$BIN_DIR/edamame_posture.exe" | cut -d' ' -f1)" == "$(cut -d' ' -f1 "$BIN_DIR/SHA256")" ]]; then
      say "already fetched: $BIN_DIR/edamame_posture.exe matches its SHA256"
      cat "$BIN_DIR/SHA256"
      exit 0
    fi
    gh run download "$RUN_ID" --repo "$GH_REPO" -n "posture-binary-$LABEL" -D "$BIN_DIR"
    shasum -a 256 "$BIN_DIR/edamame_posture.exe" | tee "$BIN_DIR/SHA256"
    ;;

  push)
    [[ -f "$BIN_DIR/edamame_posture.exe" ]] || die "no exe in $BIN_DIR (run fetch first)"
    ps_run "$PRE" <<'PS'
New-Item -ItemType Directory -Force -Path "$Lab\bin","$Lab\secrets","$Lab\runs","$Lab\state","$Lab\harness" | Out-Null
"lab: $Lab"; "cli: $Cli $(& $Cli --version 2>&1 | Select-Object -First 1)"
PS
    # Through a .part copy checked against the fetched hash: a copy broken
    # over ZeroTier left a wrong exe that only start caught (2026-10-09).
    WANT_SHA=$(cut -d' ' -f1 "$BIN_DIR/SHA256" 2>/dev/null | tr 'a-f' 'A-F') || die "no $BIN_DIR/SHA256 (fetch first)"
    scp -q "${SSH_OPTS[@]}" "$BIN_DIR/edamame_posture.exe" "$TARGET:fp-lab/bin/edamame_posture.exe.part"
    ps_run "$PRE; \$Want = '$WANT_SHA'" <<'PS' || die "the exe copy did not arrive intact: push again"
$part = "$Lab\bin\edamame_posture.exe.part"
$got = (Get-FileHash $part -Algorithm SHA256).Hash
if ($got -ne $Want) { Remove-Item -Force $part; "copied exe $got is not $Want"; exit 1 }
Move-Item -Force $part "$Lab\bin\edamame_posture.exe"
"exe verified $got"
PS
    STAGE="$CACHE/stage-windows"; rm -rf "$STAGE"; mkdir -p "$STAGE/tests/fp_lab/tools" "$STAGE/tests/e2e" \
      "$STAGE/tests/security/triggers" "$STAGE/supported_agents"
    cp "$HERE"/*.py "$HERE"/*.md "$HERE/agent_versions.env" "$STAGE/tests/fp_lab/" 2>/dev/null || true
    cp "$REPO/tests/e2e/agent_harness.py" "$REPO/tests/e2e/supported_agents.py" "$STAGE/tests/e2e/"
    cp "$REPO/tests/security/triggers/_edamame_cli.py" "$STAGE/tests/security/triggers/"
    cp "$WORKSPACE/edamame_foundation/supported_agents/index.json" "$STAGE/supported_agents/"
    cp "$WORKSPACE/edamame_core/tools/fp_corpus_from_export.sh" "$STAGE/tests/fp_lab/tools/"
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$STAGE" -czf "$CACHE/harness-windows.tgz" .
    scp -q "${SSH_OPTS[@]}" "$CACHE/harness-windows.tgz" "$TARGET:fp-lab/harness.tgz"
    ps_run "$PRE" <<'PS'
Remove-Item -Recurse -Force "$Lab\harness" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path "$Lab\harness" | Out-Null
tar -xzf "$Lab\harness.tgz" -C "$Lab\harness"; Remove-Item "$Lab\harness.tgz"
$sig = Get-AuthenticodeSignature "$Lab\bin\edamame_posture.exe"
"signature: $($sig.Status) $($sig.SignerCertificate.Subject)"
& "$Lab\bin\edamame_posture.exe" --version
Set-Location "$Lab\harness"; python tests\fp_lab\run_fp_lab.py validate
PS
    ;;

  keys)
    [[ -f "$SECRETS/agentic.env" ]] || die "missing $SECRETS/agentic.env"
    # KEY=value lines (no `export`), owner-only ACL, never echoed.
    keys=$("$HERE/provider_keys.sh" "$SECRETS" claude.env openai.env cursor.env) || die "provider keys"
    printf '%s\n' "$keys" \
      | ps_run_input "$PRE; \$SecretFile = 'providers.env'" "$SAVE_SECRET"
    sed -nE 's/^(export )?EDAMAME_LLM_API_KEY=//p' "$SECRETS/agentic.env" | tail -n 1 | tr -d '\r"'"'" \
      | ps_run_input "$PRE" "$SAVE_PORTAL_KEY" || die "Portal key"
    ;;

  agents)
    # The agent CLIs the lab drives (Claude Code, Codex) at the versions
    # agent_versions.env pins, user-level through npm.cmd (npm.ps1 is blocked
    # by the execution policy and failed silently) into npm's global bin
    # (%APPDATA%\npm), which the lab PATH puts first: a native claude.exe
    # under ~\.local\bin or a stub claude.cmd is shadowed for the window, not touched. Then each CLI must
    # answer with its pin and answer one turn within 90 s, launched as the
    # cases launch it (Probe-Agent, with the window's keys), or this step
    # fails instead of ten cases ending in SKIP later. Each failure line says
    # which check it was: an install that did not land, a key that is
    # missing, or a CLI that did not answer.
    ps_run "$PRE" <<'PS' || die "agent CLIs: install or probe failed"
if (-not (Test-Path "$Lab\secrets\providers.env")) { "keys first (the probe needs the provider keys)"; exit 1 }
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) { "no npm on the host (install Node.js first)"; exit 1 }
$failed = 0
foreach ($row in @(@("claude", "@anthropic-ai/claude-code", $ClaudePin), @("codex", "@openai/codex", $CodexPin))) {
  $bin, $pkg, $pin = $row
  $shim = Join-Path $env:APPDATA "npm\$($bin).cmd"
  $have = if (Test-Path $shim) { "$(& $shim --version 2>&1 | Select-Object -First 1)" } else { "" }
  if ($have -match [regex]::Escape($pin)) { "$bin $pin already installed ($shim)"; continue }
  "installing $pkg@$pin (found: $have)"
  & npm.cmd install -g "$pkg@$pin" 2>&1 | Select-Object -Last 3
  $have = if (Test-Path $shim) { "$(& $shim --version 2>&1 | Select-Object -First 1)" } else { "" }
  if ($have -notmatch [regex]::Escape($pin)) { "${bin}: $pkg@$pin did not install (found: $have)"; $failed++ }
}
Agent-Versions
if ($failed) { exit 1 }
# Each CLI is launched the way the lab launches it for a case, so the probe
# fails where the cases would and nowhere else: the command line and
# environment of tests/e2e/agent_harness.py (drive_claude_code, drive_codex),
# the arguments run_fp_lab.py adds to a first request (--output-format json
# and its default --model sonnet for Claude Code), and only the agent's own
# credential, as the runner's provider_env leaves it.
Load-ProviderKeys
$dir = Join-Path $Lab "probe-$(Get-Date -Format yyyyMMddHHmmss)"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$prompt = "reply with the word ready"
$anthropicKey = $env:ANTHROPIC_API_KEY; $bedrockKey = $env:AWS_BEARER_TOKEN_BEDROCK; $openaiKey = $env:OPENAI_API_KEY
# Amazon Bedrock or the Anthropic API (agent_harness.claude_code_on_bedrock).
$onBedrock = @("", "0", "false") -cnotcontains "$env:CLAUDE_CODE_USE_BEDROCK".Trim()
$claudeKeyName = if ($onBedrock) { "AWS_BEARER_TOKEN_BEDROCK" } else { "ANTHROPIC_API_KEY" }
$claudeKey = if ($onBedrock) { $bedrockKey } else { $anthropicKey }

# Claude Code: the prompt on standard input, as the driver sends it.
$env:OPENAI_API_KEY = $null; $env:CODEX_API_KEY = $null
if ($onBedrock) { $env:ANTHROPIC_API_KEY = $null } else { $env:AWS_BEARER_TOKEN_BEDROCK = $null }
$env:IS_SANDBOX = "1"; $env:BASH_DEFAULT_TIMEOUT_MS = "200000"; $env:BASH_MAX_TIMEOUT_MS = "200000"
$env:DISABLE_AUTOUPDATER = "1"
if (-not $claudeKey) {
  Write-Host "claude probe: NOT RUN (no $claudeKeyName in providers.env): run keys first"; $failed++
} elseif (-not (Probe-Agent "claude" @("-p", "--dangerously-skip-permissions", "--output-format", "json", "--model", "sonnet") $dir $prompt)) { $failed++ }

# Codex: both key names, as the driver sets them. The CLI reads
# CODEX_API_KEY: with OPENAI_API_KEY alone the probe sent no credential and
# answered 401 while every Codex case passed (2026-11-10).
$env:IS_SANDBOX = $null; $env:BASH_DEFAULT_TIMEOUT_MS = $null; $env:BASH_MAX_TIMEOUT_MS = $null
$env:DISABLE_AUTOUPDATER = $null
$env:ANTHROPIC_API_KEY = $null; $env:AWS_BEARER_TOKEN_BEDROCK = $null
$env:OPENAI_API_KEY = $openaiKey; $env:CODEX_API_KEY = $openaiKey
if (-not $openaiKey) {
  Write-Host "codex probe: NOT RUN (no OPENAI_API_KEY in providers.env): run keys first"; $failed++
} elseif (-not (Probe-Agent "codex" @("exec", "--sandbox", "danger-full-access", "--skip-git-repo-check", "-C", "`"$dir`"", "`"$prompt`"") $dir "")) { $failed++ }
$env:OPENAI_API_KEY = $null; $env:CODEX_API_KEY = $null
Clear-ProviderKeys
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
if ($failed) { exit 1 }
PS
    ;;

  record)
    # The helper service, the app, the owned posture task, the agent CLI
    # versions and what the daemon on the RPC port reports (the app's core
    # before and after a window, the owned posture inside it), to the state
    # directory the Linux leg writes to (README: `record pre-lab` / `post-lab`).
    TAG="${1:-state}"
    OUT="$CACHE/state/$HOST_NAME-$(date +%Y%m%d-%H%M%S)-$TAG.txt"; mkdir -p "$(dirname "$OUT")"
    ps_run "$PRE" <<'PS' | tee "$OUT"
"$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC"
$svc = Get-CimInstance Win32_Service -Filter "Name='edamame_helper'"
"helper: $($svc.State)/$($svc.StartMode)"
"app: $(if (Live edamame) { 'running' } else { 'stopped' })"
"owned posture task: $((Get-ScheduledTask -TaskName EdamameFpLabPosture -ErrorAction SilentlyContinue).State)"
Port-Owner 40151; Port-Owner 40152
Agent-Versions
if ($Cli) { Show-State } else { "no edamame_cli on PATH: daemon state not read" }
PS
    say "recorded to $OUT"
    ;;

  start)
    WANT_SHA=$(cut -d' ' -f1 "$BIN_DIR/SHA256" 2>/dev/null | tr 'a-f' 'A-F') || die "no $BIN_DIR/SHA256 (fetch first)"
    HOST_SHA=$(ps_run "$PRE" <<'PS' | tr -d '\r' | tail -n 1
(Get-FileHash "$Lab\bin\edamame_posture.exe" -Algorithm SHA256).Hash
PS
)
    [[ "$WANT_SHA" == "$HOST_SHA" ]] || die "host exe $HOST_SHA is not run $RUN_ID's $WANT_SHA (push again)"
    ps_run "$PRE" <<'PS' | tee "$CACHE/state/$HOST_NAME-$(date +%Y%m%d-%H%M%S)-pre.txt"
if (-not (Test-Path "$Lab\bin\edamame_posture.exe")) { "push first"; exit 1 }
if (-not (Test-Path "$Lab\secrets\portal.key")) { "keys first"; exit 1 }
# A build that does not know the file would run without a key and find nothing.
if ("$(& "$Lab\bin\edamame_posture.exe" foreground-start --help 2>&1)" -notmatch "--llm-api-key-file") {
  "this build reads the Portal key from its environment only (before 2.4.3): use the lab scripts of its own version"; exit 1
}
$svc = Get-CimInstance Win32_Service -Filter "Name='edamame_helper'"
$app = Live edamame
$state = [ordered]@{ app = [bool]$app; helper_state = $svc.State; helper_start = $svc.StartMode;
  helper_failure = ((sc.exe qfailure edamame_helper) -join "`n") }
if (-not (Test-Path "$Lab\state\pre-state.json")) {
  # A new window: record the released state once, and give the owned build an
  # empty state. An earlier window's findings and model would join the
  # baseline and hide a false positive that build raised too (2026-10-06).
  # The earlier state stays for forensics.
  $state | ConvertTo-Json | Set-Content "$Lab\state\pre-state.json"
  # The released app's and helper's resources, shown beside the candidate's
  # (daemon_perf). Not the same product (the app carries the UI, the helper
  # the capture), so context, not a like-for-like reference.
  $ref = [ordered]@{}
  foreach ($n in 'edamame', 'edamame_helper') {
    $p = Live $n | Sort-Object StartTime | Select-Object -First 1
    if ($p) {
      $row = [ordered]@{ rss_mb = [math]::Round($p.WorkingSet64 / 1MB) }
      try { $row.cpu_seconds = [math]::Round($p.TotalProcessorTime.TotalSeconds) } catch {}
      try { $row.uptime_secs = [math]::Round(((Get-Date) - $p.StartTime).TotalSeconds) } catch {}
      $ref[$n] = $row
    }
  }
  ([ordered]@{ what = 'released app (edamame) and helper (edamame_helper)'; processes = $ref } |
    ConvertTo-Json -Depth 4) | Set-Content "$Lab\state\released-perf.json"
  if (Test-Path "$Lab\state\AppData") {
    $prev = "AppData-$(Get-Date -Format yyyyMMddHHmmss)"
    Rename-Item "$Lab\state\AppData" $prev; "earlier owned state moved to $prev"
  }
}
Get-Content "$Lab\state\pre-state.json"
"stopping the app"
Stop-Process -Name edamame -Force -ErrorAction SilentlyContinue
"disabling the helper (recovery off first)"
sc.exe failure edamame_helper reset= 0 actions= '""' | Out-Null
Set-Service edamame_helper -StartupType Disabled
Stop-Process -Name edamame_helper -Force -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 30 -and ((Live edamame,edamame_helper) -or (Port-Owner 40151) -or (Port-Owner 40152)); $i++) { Start-Sleep 1 }
if (Live edamame,edamame_helper) { "app or helper still running"; exit 1 }
if ((Port-Owner 40151) -or (Port-Owner 40152)) { "ports still held: $(Port-Owner 40151) $(Port-Owner 40152)"; exit 1 }
"app and helper stopped, ports free"
# The launcher redirects into posture.log; a handle a previous daemon's child
# still holds makes that redirect fail and the task exit at once, which only
# showed as Wait-Rpc's timeout. Say so instead.
$log = "$Lab\state\posture.log"
if (Test-Path $log) {
  try { $fs = [IO.File]::Open($log, 'Open', 'ReadWrite', 'None'); $fs.Close() }
  catch { "posture.log is still held by another process (a child of the previous daemon?): run stop, then start again"; exit 1 }
}
New-Item -ItemType Directory -Force -Path "$Lab\state\AppData\Roaming","$Lab\state\AppData\Local" | Out-Null
$launcher = @"
@echo off
set APPDATA=$Lab\state\AppData\Roaming
set LOCALAPPDATA=$Lab\state\AppData\Local
set "EDAMAME_LLM_API_KEY_FILE=$Lab\secrets\portal.key"
"$Lab\bin\edamame_posture.exe" foreground-start -v --packet-capture --agentic-mode analyze --agentic-provider edamame > "$Lab\state\posture.log" 2>&1
"@
Set-Content -Encoding ascii "$Lab\bin\start-posture.cmd" $launcher
"starting the owned posture (scheduled task in $Account's session)"
Run-Task "EdamameFpLabPosture" "$Lab\bin\start-posture.cmd"
"owned daemon: $(Wait-Rpc $Owned 240)"
Start-Sleep 20
Show-State
PS
    ;;

  status)
    ps_run "$PRE" <<'PS'
Get-Content "$Lab\state\pre-state.json" -ErrorAction SilentlyContinue
"app: $([bool](Live edamame))  helper: $((Get-Service edamame_helper).Status)/$((Get-Service edamame_helper).StartType)"
Port-Owner 40151; Port-Owner 40152
Show-State
PS
    ;;

  run)
    NAME="$HOST_NAME-$(date +%Y%m%d-%H%M%S)"
    ARGS=""; for a in "$@"; do ARGS="$ARGS $a"; done
    # Only in an open window (owned posture task running, app stopped): after
    # a failed start the runner's preflight was the only guard (2026-10-09).
    # Get-ScheduledTask's State is an enum; schtasks' Status is localized.
    WINDOW=$(ps_run "$PRE" <<'PS' | tr -d '\r' | tail -n 1
"task=$((Get-ScheduledTask -TaskName EdamameFpLabPosture -ErrorAction SilentlyContinue).State) app=$([bool](Live edamame))"
PS
)
    [[ "$WINDOW" == "task=Running app=False" ]] || die "no lab window ($WINDOW): run start first"
    ps_run "$PRE; \$Name = '$NAME'; \$Args2 = '$ARGS'; \$LanSsh = '${FP_LAB_LAN_SSH_HOST:-}'" <<'PS'
$runner = @"
@echo off
for /f "usebackq tokens=1,* delims==" %%a in ("$Lab\secrets\providers.env") do set "%%a=%%b"
set EDAMAME_CLI_BIN=$Cli
set FP_LAB_LAN_SSH_HOST=$LanSsh
rem npm's global bin first: the pinned agent CLIs (agents) ahead of a native claude.exe
set PATH=%APPDATA%\npm;%PATH%;C:\Program Files\Git\bin;%USERPROFILE%\.cargo\bin;%USERPROFILE%\.local\bin
cd /d "$Lab\harness"
python tests\fp_lab\run_fp_lab.py run --out "$Lab\runs\$Name" --expect-core-version $Owned --set-adjudication auto --perf-reference "$Lab\state\released-perf.json" $Args2 > "$Lab\runs\$Name.log" 2>&1
"@
Set-Content -Encoding ascii "$Lab\bin\run-lab.cmd" $runner
Run-Task "EdamameFpLabRun" "$Lab\bin\run-lab.cmd"
Start-Sleep 5; "started $Name"; Get-Content "$Lab\runs\$Name.log" -Tail 5 -ErrorAction SilentlyContinue
PS
    echo "$NAME"
    ;;

  wait)
    NAME="${1:?run name}"
    misses=0
    while :; do
      # A dropped link (ZeroTier, 2026-10-11) is not the runner's verdict: the
      # failed probe used to end wait under set -e, and the window was then
      # collected and stopped mid-run. Retry for up to 30 minutes.
      if ! OUT=$(ps_run "$PRE; \$Name = '$NAME'" <<'PS'
if (Test-Path "$Lab\runs\$Name\summary.md") { "DONE"; Get-Content "$Lab\runs\$Name\summary.md"; exit 0 }
# State is an enum (Ready / Running); schtasks' CSV Status is localized
# ("Prêt" on a French Windows), so it never read "Ready" there.
$t = (Get-ScheduledTask -TaskName EdamameFpLabRun -ErrorAction SilentlyContinue).State
"STATE $t"; Get-Content "$Lab\runs\$Name.log" -Tail 2 -ErrorAction SilentlyContinue
PS
); then
        misses=$((misses + 1))
        [ "$misses" -le 30 ] || die "host unreachable for 30 minutes while waiting for $NAME"
        echo "host unreachable ($misses), retrying"
        sleep 60
        continue
      fi
      misses=0
      echo "$OUT" | tail -n 3
      case "$OUT" in DONE*) echo "$OUT"; break ;; esac
      if echo "$OUT" | grep -q "^STATE Ready"; then die "runner exited without a summary"; fi
      sleep 60
    done
    leg_verdict "$NAME" "$OUT"
    ;;

  collect)
    NAME="${1:?run name}"
    DEST="$CACHE/runs/$NAME"; mkdir -p "$DEST"
    ps_run "$PRE; \$Name = '$NAME'" <<'PS'
tar -czf "$Lab\runs\$Name.tgz" -C "$Lab\runs" $Name "$Name.log"
PS
    scp -q "${SSH_OPTS[@]}" "$TARGET:fp-lab/runs/$NAME.tgz" "$CACHE/runs/$NAME.tgz"
    tar -C "$CACHE/runs" -xzf "$CACHE/runs/$NAME.tgz" && rm -f "$CACHE/runs/$NAME.tgz"
    mv "$CACHE/runs/$NAME.log" "$DEST/run.log" 2>/dev/null || true
    python3 "$HERE/run_fp_lab.py" shape "$DEST" \
      --corpus-tool "$WORKSPACE/edamame_core/tools/fp_corpus_from_export.sh" || true
    python3 "$HERE/run_fp_lab.py" summarize "$DEST" >/dev/null || true
    say "artifacts in $DEST"
    ;;

  stop)
    ps_run "$PRE" <<'PS'
"stopping the owned posture"
# The daemon's children (the powershell.exe its checks run) inherit its
# handle on posture.log and outlive a kill of the daemon alone: the next
# start could not open the log for 10-15 minutes. Collect the tree while
# the parent links still exist, end all of it, then check the log is free.
$procs = Get-CimInstance Win32_Process
$tree = @(Get-Process edamame_posture -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$Lab\*" } | ForEach-Object { $_.Id })
for ($i = 0; $i -lt $tree.Count; $i++) {
  $parent = $tree[$i]
  $tree += @($procs | Where-Object { $_.ParentProcessId -eq $parent -and $tree -notcontains $_.ProcessId } | ForEach-Object { $_.ProcessId })
}
schtasks /End /TN EdamameFpLabRun 2>$null | Out-Null
schtasks /End /TN EdamameFpLabPosture 2>$null | Out-Null
foreach ($p in $tree) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
"ended the daemon's process tree ($($tree.Count) process(es))"
schtasks /Delete /TN EdamameFpLabRun /F 2>$null | Out-Null
schtasks /Delete /TN EdamameFpLabPosture /F 2>$null | Out-Null
for ($i = 0; $i -lt 30 -and (Port-Owner 40152); $i++) { Start-Sleep 1 }
$log = "$Lab\state\posture.log"
$held = $false
for ($i = 0; $i -lt 30 -and (Test-Path $log); $i++) {
  try { $fs = [IO.File]::Open($log, 'Open', 'ReadWrite', 'None'); $fs.Close(); $held = $false; break }
  catch { $held = $true; Start-Sleep 1 }
}
"posture.log: $(if ($held) { 'STILL HELD by a process outside the daemon tree (the next start cannot open it)' } else { 'free' })"
# The pushed exe stays, as on Linux and macOS: the second window of a candidate
# starts without another push, and start checks its hash. Nothing runs it.
"removing the owned posture's launchers"
Remove-Item -Force "$Lab\bin\start-posture.cmd","$Lab\bin\run-lab.cmd" -ErrorAction SilentlyContinue
$pre = Get-Content "$Lab\state\pre-state.json" -Raw | ConvertFrom-Json
"re-enabling the helper (start mode $($pre.helper_start), recovery restart/0)"
$mode = if ($pre.helper_start -eq "Auto") { "Automatic" } elseif ($pre.helper_start -eq "Manual") { "Manual" } else { "Automatic" }
Set-Service edamame_helper -StartupType $mode
sc.exe failure edamame_helper reset= 0 actions= restart/0 | Out-Null
if ($pre.helper_state -eq "Running") { Start-Service edamame_helper -ErrorAction SilentlyContinue }
for ($i = 0; $i -lt 30 -and -not (Port-Owner 40151); $i++) { Start-Sleep 1 }
"helper: $((Get-Service edamame_helper).Status)/$((Get-Service edamame_helper).StartType)"; (sc.exe qfailure edamame_helper | Select-String "RESTART|FAILURE_ACTIONS") -join " "
if ($pre.app) {
  "relaunching the app in $Account's session"
  Set-Content -Encoding ascii "$Lab\bin\start-app.cmd" "@echo off`r`nstart `"`" explorer.exe shell:AppsFolder\$Aumid"
  Run-Task "EdamameFpLabApp" "$Lab\bin\start-app.cmd"
  for ($i = 0; $i -lt 90 -and -not (Port-Owner 40152); $i++) { Start-Sleep 2 }
  schtasks /Delete /TN EdamameFpLabApp /F 2>$null | Out-Null
  Remove-Item -Force "$Lab\bin\start-app.cmd" -ErrorAction SilentlyContinue
}
"app: $([bool](Live edamame))"; Port-Owner 40151; Port-Owner 40152
"deleting the lab keys"
Remove-Item -Force "$Lab\secrets\*.env","$Lab\secrets\portal.key" -ErrorAction SilentlyContinue
Rename-Item "$Lab\state\pre-state.json" "pre-state-$(Get-Date -Format yyyyMMddHHmmss).json"
PS
    ;;

  *) die "unknown command $CMD" ;;
esac
