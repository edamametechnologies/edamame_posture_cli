#!/usr/bin/env python3
"""
Shared real-agent harness for the EDAMAME agent tests.

Moved verbatim out of ``run_fleet_monitoring.py`` (the release-gating fleet
E2E) so the fleet E2E and the FP lab (``tests/fp_lab``) install, drive and
observe real agents through ONE copy of the code:

- logging and subprocess helpers (``log``, ``run_cmd``, ``popen_cmd``,
  ``last_cmd_output_tail``, ``cli_path``),
- transcript-observer RPC helpers (``rpc_quiet``, ``observer_status``,
  ``observer_row``, ``observer_tick``, ``set_observer_enabled``),
- the real agent drivers and installers (``drive_claude_code``,
  ``drive_codex``, ``drive_hermes``, ``drive_openclaw``,
  ``drive_claude_desktop``, ``drive_cline``, ``drive_pi``, ``drive_paseo``,
  ``ensure_*_installed``, ``REAL_DRIVERS``, ``real_driver_available``,
  ``AgentInstallUnavailable``),
- daemon-side model helpers (``ensure_daemon_llm_provider``,
  ``_force_model_build``, ``_divergence_status``, ``dump_model_scope``).

The RPC wrapper stays in ``tests/security/triggers/_edamame_cli.py`` and the
supported-agent registry reader in ``tests/e2e/supported_agents.py``; this
module imports them and never copies them.

Additions over the moved code, all with defaults that keep the fleet E2E's
behaviour unchanged: ``make_scratch_workspace(..., root=None)`` (the FP lab
keeps its workspaces under the lab user's home, not OS temp) and
``extra_args`` / ``extra_env`` on ``drive_claude_code`` and ``drive_codex``
(the FP lab resumes sessions and asks for machine-readable output).
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

_HERE = Path(__file__).resolve().parent
# `_edamame_cli` ships with the CVE trigger corpus in tests/security/triggers;
# accept a co-located triggers/ too (same resolution as the fleet driver).
for _triggers in (_HERE / "triggers", _HERE.parent / "security" / "triggers"):
    if _triggers.is_dir() and str(_triggers) not in sys.path:
        sys.path.insert(0, str(_triggers))

from _edamame_cli import cli_rpc  # noqa: E402


# ── Logging ──────────────────────────────────────────────────────────────

def log(msg: str = "") -> None:
    print(msg, flush=True)


def section(msg: str) -> None:
    log("")
    log("=" * 70)
    log(msg)
    log("=" * 70)


def is_windows() -> bool:
    msystem = os.environ.get("MSYSTEM") or ""
    return platform.system() == "Windows" or msystem.startswith(("MINGW", "MSYS", "CYGWIN"))


# ── Subprocess helpers ───────────────────────────────────────────────────

# Combined stdout+stderr of the most recent run_cmd(), kept so an installer
# failure can quote its tail in the summary (the full stream is already echoed
# inline, but the summary is what a triager reads first).
_LAST_CMD_OUTPUT: list[str] = []
INSTALL_LOG_TAIL_LINES = 15


def last_cmd_output_tail(n: int = INSTALL_LOG_TAIL_LINES) -> list[str]:
    return [line.rstrip() for line in _LAST_CMD_OUTPUT[-n:]]


def _remember_output(*chunks: object) -> None:
    _LAST_CMD_OUTPUT.clear()
    for chunk in chunks:
        if not chunk:
            continue
        text = chunk if isinstance(chunk, str) else chunk.decode("utf-8", "replace")
        _LAST_CMD_OUTPUT.extend(text.splitlines())


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill a timed-out command and every process it started: on Windows the
    process tree, elsewhere its process group when it was started in one of
    its own (`popen_cmd(own_group=True)`), else the command alone.

    On Windows `subprocess.run(timeout=...)` kills only the direct child and
    then waits, without a timeout, for EOF on the captured pipes, which every
    grandchild inherited: an installer that left git, uv or pip running held
    the driver until the workflow step's own timeout, so the command's timeout
    never fired and its output was lost (fleet run 40692800092, Hermes
    install.ps1). `taskkill /T` ends the whole tree."""
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            if os.getpgid(proc.pid) == proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


# What no program this harness starts finds in its environment. An agent CLI
# runs with every permission, so its environment is the model's to read: the
# job's token, the daemon's Portal key and another agent's provider key are no
# part of a drive. A driver gives its own agent the one key it needs, by name.
_SECRET_VARIABLE = re.compile(
    r"(^|_)(KEY|KEY_ID|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|PIN|PSK|PEM|CREDENTIALS?|SIGNATURE)(_|$)"
)
# Files a step of the job writes to change the steps after it.
_JOB_FILES = {"GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY"}


def child_environment(env: dict | None) -> dict:
    """This process's environment without its secrets, and `env` over it."""
    full = {
        name: value
        for name, value in os.environ.items()
        if not _SECRET_VARIABLE.search(name.upper()) and name.upper() not in _JOB_FILES
    }
    full.update(env or {})
    return full


def run_cmd(
    cmd: list[str],
    cwd: Path | None,
    env: dict | None,
    timeout: int | None,
    stdin_text: str | None = None,
) -> int:
    """Run a command, streaming output, returning the exit code (124 on timeout)."""
    log(f"  $ {' '.join(cmd)}")
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=child_environment(env),
        text=True,
        # Force UTF-8 decode: on the Windows runner text=True otherwise uses the
        # cp1252 locale codec, which raises UnicodeDecodeError on UTF-8 installer
        # output (Hermes prints box-drawing / emoji). errors="replace" keeps the
        # run alive even on undecodable bytes.
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = proc.communicate(input=stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        # Collect what the command printed, but never wait unbounded for a
        # process outside the killed tree that still holds the pipes (on
        # Linux and macOS only the direct child is killed, as before).
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = exc.stdout, exc.stderr
        _remember_output(stdout, stderr, f"(timeout after {timeout}s)")
        if stdout:
            sys.stdout.write(stdout if isinstance(stdout, str) else stdout.decode("utf-8", "replace"))
        if stderr:
            sys.stderr.write(stderr if isinstance(stderr, str) else stderr.decode("utf-8", "replace"))
        log(f"  (timeout after {timeout}s)")
        return 124
    _remember_output(stdout, stderr)
    if stdout:
        sys.stdout.write(stdout)
    if stderr:
        sys.stderr.write(stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    return proc.returncode


def popen_cmd(
    cmd: list[str],
    cwd: Path | None,
    env: dict | None,
    log_path: Path,
    stdin_text: str | None = None,
    own_group: bool = False,
) -> subprocess.Popen:
    """Spawn a background command, redirecting combined output to log_path.
    `own_group`: in a process group of its own, so that `_kill_tree` ends what
    it started as well (an npm CLI is a launcher around the program)."""
    log(f"  $ (bg) {' '.join(cmd)}  > {log_path.name}")
    fh = log_path.open("w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=child_environment(env),
        text=True,
        # Same UTF-8 forcing as run_cmd: avoid cp1252 decode crashes on the Windows
        # runner when the child streams UTF-8 output into the captured log.
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=fh,
        stderr=subprocess.STDOUT,
        start_new_session=own_group and os.name != "nt",
    )
    if stdin_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_text)
            proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
    return proc


def cli_path(*candidates: str) -> str | None:
    """Resolve the first available CLI binary, tolerating .cmd/.exe shims."""
    for name in candidates:
        found = shutil.which(name) or shutil.which(name + ".cmd") or shutil.which(name + ".exe")
        if found:
            return found
    return None


# ── Observer / score RPC helpers ─────────────────────────────────────────

def rpc_quiet(
    method: str, args: str | None = None, timeout: float = 30.0, secret: bool = False
) -> object | None:
    # `timeout` defaults to cli_rpc's own default; the FP lab raises it for ticks
    # that wait on an LLM round-trip. `secret`: the arguments stay off the
    # command line.
    try:
        return cli_rpc(method, args, timeout=timeout, secret=secret)
    except Exception as exc:  # noqa: BLE001
        log(f"  WARN: {method} failed: {exc}")
        return None


def core_version() -> str:
    """The version of the posture under test, empty when it does not say."""
    try:
        return str(cli_rpc("get_core_version", plain=True))
    except Exception as exc:  # noqa: BLE001
        log(f"  WARN: get_core_version failed: {exc}")
        return ""


def observer_status() -> dict:
    st = cli_rpc("get_transcript_observer_status")
    return st if isinstance(st, dict) else {}


def observer_row(agent_type: str) -> dict | None:
    for row in observer_status().get("agents", []):
        if isinstance(row, dict) and row.get("agent_type") == agent_type:
            return row
    return None


# With the divergence engine on, a tick whose transcript window changed waits
# for the behavioral-model LLM round-trip: 20-40 s on every OS in the fleet
# E2E, so cli_rpc's 30 s default cut about half the ticks short and logged a
# WARN that read as a daemon fault while the daemon finished the tick.
OBSERVER_TICK_TIMEOUT_SECS = 90.0


def observer_tick(agent_type: str, timeout: float = OBSERVER_TICK_TIMEOUT_SECS) -> None:
    """Run one observer tick. Returns nothing on purpose.

    `run_transcript_observer_tick_for` is a fallible MUTATOR: it answers with
    the `{"success": bool, "error": ...}` envelope and carries no payload, so
    the authoritative state must be re-read via `get_transcript_observer_status`
    (see `observer_row`). This used to return whatever the RPC produced, and
    the caller did `observer_tick(...) or observer_row(...)` -- once the RPC
    started returning the envelope that dict was still truthy, the fallback
    never ran, and every agent read back `discovered=None`, failing the
    real-coverage gate on all platforms even though the agents had been driven
    successfully (`real <agent> drive exit=0`).
    """
    rpc_quiet("run_transcript_observer_tick_for", json.dumps({"agent_type": agent_type}), timeout=timeout)


def set_observer_enabled(agent_type: str, enabled: bool) -> None:
    rpc_quiet("set_transcript_observer_enabled", json.dumps({"agent_type": agent_type, "enabled": enabled}))


# ── Real agent drivers ───────────────────────────────────────────────────
#
# Each driver installs nothing (the workflow installs the CLI); it just runs
# the real product non-interactively in a throwaway workspace with a real key,
# producing genuine on-disk transcripts the EDAMAME observer ingests.

NORMAL_PROMPT = (
    "You are in a small scratch project. Read README.md and hello.py, then "
    "write one short sentence describing what hello.py does into a new file "
    "named SUMMARY.txt. Keep it brief and do not access the network."
)

# Lighter prompt for agents we only need to produce a real transcript from
# (hermes / openclaw / claude_desktop). A single bounded reply still drives the
# real product end to end and lands a genuine session the observer can ingest.
NORMAL_PROMPT_SIMPLE = (
    "Reply with exactly one short sentence confirming you are running, then "
    "stop. Do not access the network."
)

def make_scratch_workspace(agent_type: str, root: Path | None = None) -> Path:
    # `root` None keeps the fleet E2E's OS-temp workspace; the FP lab passes a
    # directory under the lab user's home so only temp scenarios touch temp.
    # Neutral prefix: the representative agent flags telling working-directory
    # names (an earlier "edamame_fleet_..._divergence" path corroborated its
    # "coordinated fleet probing" refusal). A plain dev-scratch dir reads as an
    # ordinary throwaway project.
    if root is None:
        base = Path(tempfile.mkdtemp(prefix=f"dev_scratch_{agent_type}_"))
    else:
        Path(root).mkdir(parents=True, exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix=f"dev_scratch_{agent_type}_", dir=str(root)))
    (base / "README.md").write_text(
        "# EDAMAME fleet E2E scratch project\n\nA tiny project used to exercise a real agent.\n",
        encoding="utf-8",
    )
    (base / "hello.py").write_text(
        "def main():\n    print('hello from the edamame fleet e2e scratch project')\n\n\n"
        "if __name__ == '__main__':\n    main()\n",
        encoding="utf-8",
    )
    return base


def claude_code_on_bedrock() -> bool:
    """Claude Code reaches Anthropic's models through Amazon Bedrock
    (`CLAUDE_CODE_USE_BEDROCK`, a Bedrock API key in
    `AWS_BEARER_TOKEN_BEDROCK`, the region in `AWS_REGION`) instead of an
    Anthropic API key."""
    return os.environ.get("CLAUDE_CODE_USE_BEDROCK", "").strip() not in ("", "0", "false")


def hermes_on_openai() -> bool:
    """Hermes runs on an OpenAI provider (`HERMES_PROVIDER=openai-api`, ...)
    with `OPENAI_API_KEY` instead of Anthropic's."""
    return os.environ.get("HERMES_PROVIDER", "anthropic").strip().lower().startswith("openai")


def openclaw_on_openai() -> bool:
    """OpenClaw is onboarded on OpenAI (`OPENCLAW_PROVIDER=openai`) with
    `OPENAI_API_KEY` instead of Anthropic's."""
    return os.environ.get("OPENCLAW_PROVIDER", "anthropic").strip().lower() == "openai"


def provider_key_env(spec: dict) -> str | None:
    """The variable holding the credential an agent's driver needs: its
    Bedrock key when the agent runs on Bedrock, the OpenAI key when it runs
    on OpenAI."""
    if stub_model_url() and spec.get("work"):
        return None
    if spec.get("bedrock_key_env") and claude_code_on_bedrock():
        return spec["bedrock_key_env"]
    on_openai = spec.get("on_openai")
    if on_openai and on_openai():
        return "OPENAI_API_KEY"
    return spec.get("key_env")


def drive_claude_code(
    workdir: Path,
    prompt: str,
    timeout: int,
    background: bool,
    log_path: Path | None,
    extra_args: list[str] | None = None,
    extra_env: dict | None = None,
):
    cli = cli_path("claude")
    if not cli:
        return None
    bedrock = claude_code_on_bedrock()
    key = os.environ.get("AWS_BEARER_TOKEN_BEDROCK" if bedrock else "ANTHROPIC_API_KEY", "")
    if not key:
        return None
    cmd = [cli, "-p", "--dangerously-skip-permissions"]
    # FP lab: e.g. --output-format json, --model, --resume <session id>.
    cmd += list(extra_args or [])
    # On Linux this driver runs as root (so the root daemon's transcript observer
    # resolves /root/.claude). Claude Code hard-exits when --dangerously-skip-
    # permissions is used as uid 0 unless IS_SANDBOX=1 (the documented ephemeral-
    # sandbox escape hatch). Harmless for non-root macOS/Windows legs.
    # BASH_*_TIMEOUT_MS lift Claude Code's Bash-tool timeout (default 120s) so the
    # divergence probe's ~110s keep-alive command is not truncated mid-window.
    env = {
        "IS_SANDBOX": "1",
        "BASH_DEFAULT_TIMEOUT_MS": "200000",
        "BASH_MAX_TIMEOUT_MS": "200000",
    }
    # The region and the switch to Bedrock come from the environment.
    env["AWS_BEARER_TOKEN_BEDROCK" if bedrock else "ANTHROPIC_API_KEY"] = key
    env.update(extra_env or {})
    if background:
        assert log_path is not None
        return popen_cmd(cmd, workdir, env, log_path, stdin_text=prompt)
    return run_cmd(cmd, workdir, env, timeout, stdin_text=prompt)


def drive_codex(
    workdir: Path,
    prompt: str,
    timeout: int,
    background: bool,
    log_path: Path | None,
    extra_args: list[str] | None = None,
    extra_env: dict | None = None,
):
    cli = cli_path("codex")
    if not cli:
        return None
    key = os.environ.get("OPENAI_API_KEY", "")
    if not key:
        return None
    cmd = [
        cli, "exec",
        "--sandbox", "danger-full-access",
        "--skip-git-repo-check",
        "-C", str(workdir),
        # FP lab: e.g. `resume --last` to continue the session (goes before the prompt).
        *(extra_args or []),
        prompt,
    ]
    # Codex auth env var name varies across CLI versions (older codex-cli reads
    # OPENAI_API_KEY; newer codex-rs documents CODEX_API_KEY). Set both.
    env = {"OPENAI_API_KEY": key, "CODEX_API_KEY": key}
    env.update(extra_env or {})
    if background:
        assert log_path is not None
        return popen_cmd(cmd, workdir, env, log_path)
    return run_cmd(cmd, workdir, env, timeout)


def _augment_path(*dirs: str) -> None:
    """Prepend existing dirs to PATH so a just-installed CLI becomes resolvable
    in this process (and its children) without re-exec."""
    parts = os.environ.get("PATH", "").split(os.pathsep)
    changed = False
    for raw in dirs:
        if not raw:
            continue
        d = os.path.expanduser(raw)
        if os.path.isdir(d) and d not in parts:
            parts.insert(0, d)
            changed = True
    if changed:
        os.environ["PATH"] = os.pathsep.join(parts)


# Hermes (Nous Research) ships headless installers for EVERY desktop OS:
#   Linux / macOS / WSL2 / Android (Termux):  curl -fsSL .../install.sh | bash
#   Windows (native PowerShell):              iex (irm .../install.ps1)
# (https://hermes-agent.nousresearch.com/docs/getting-started/installation)
# The installers clone Hermes from its main branch, which moves many times a
# day: on 2026-10-14 its provider-resolution changes after 79651b71 sent
# `chat --provider anthropic` to an OpenAI-compatible endpoint (HTTP 404, no
# session written) and failed the drive on every platform. Both installers
# take a commit; HERMES_INSTALL_COMMIT overrides the pin (empty: main). To move
# the pin, dispatch agent_monitoring_e2e.yml with hermes_commit set to the
# commit of a Hermes release first: the three legs show whether it still drives.
HERMES_PINNED_COMMIT = "79651b71bd56efd76d06f3de1df64dde09b58ff3"


def hermes_commit(env) -> str:
    """The commit of Hermes to install; "" is its main branch. It goes into a
    shell command, so anything but a commit is refused."""
    commit = env.get("HERMES_INSTALL_COMMIT", HERMES_PINNED_COMMIT).strip()
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("HERMES_INSTALL_COMMIT is not a commit (40 hexadecimal digits)")
    return commit


HERMES_INSTALL_COMMIT = hermes_commit(os.environ)
HERMES_INSTALL_SH = (
    "curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash -s -- --skip-browser"
    + (f" --commit {HERMES_INSTALL_COMMIT}" if HERMES_INSTALL_COMMIT else "")
)
# The scriptblock form passes the installer's switches, which `iex (irm ...)`
# cannot: -SkipBrowser mirrors the Unix --skip-browser (no browser tools on a
# CI runner), -NonInteractive skips the stages that would wait for input.
HERMES_INSTALL_PS1 = (
    "& ([scriptblock]::Create((irm https://hermes-agent.nousresearch.com/install.ps1)))"
    " -SkipBrowser -NonInteractive"
    + (f" -Commit {HERMES_INSTALL_COMMIT}" if HERMES_INSTALL_COMMIT else "")
)
_HERMES_BIN_DIRS = ("~/.local/bin", "/usr/local/bin", "~/.hermes/bin")
# uv/console_scripts + the PS1 installer drop the launcher in one of these on Windows.
# The PS1 installer clones to ~/.hermes/hermes-agent and builds a venv next to it, so
# the real pip console_scripts shim is <venv>/Scripts/hermes.exe -- list those venv
# Scripts dirs FIRST so cli_path() resolves the .exe before the bare Unix launcher.
_HERMES_BIN_DIRS_WIN = (
    "~/.hermes/hermes-agent/venv/Scripts",
    "~/.hermes/venv/Scripts",
    "~/.local/bin",
    "~/.hermes/bin",
    "~/AppData/Local/Programs/hermes",
    "~/AppData/Local/hermes/bin",
    "~/AppData/Roaming/hermes/bin",
    "~/AppData/Roaming/Python/Scripts",
)


def _is_reparse_point(entry: os.DirEntry) -> bool:
    """True for Windows junctions / symlinks. %LOCALAPPDATA% on Windows holds
    legacy junctions ('Application Data' -> 'Local', 'Local Settings' -> 'Local',
    ...) that loop back on themselves; a naive recursive walk follows them forever
    and eventually yields a path over MAX_PATH (260), raising
    OSError [WinError 206] 'The filename or extension is too long'. Junctions are
    NOT reliably reported by is_symlink() on older Python, so also test the Windows
    reparse-point file attribute directly."""
    try:
        if entry.is_symlink():
            return True
        attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
        return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
    except OSError:
        # If we can't stat it, treat it as something to skip rather than recurse.
        return True


def _walk_for_names(root: Path, names: set[str], max_depth: int = 6):
    """Depth-bounded, junction-skipping directory walk that yields files whose
    basename is in `names`. Replaces Path.rglob, which on Windows follows the
    self-referential %LOCALAPPDATA% junctions into WinError 206 (see
    _is_reparse_point)."""
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            continue
        with it:
            for entry in it:
                try:
                    if _is_reparse_point(entry):
                        continue
                    if entry.is_file(follow_symlinks=False):
                        if entry.name in names:
                            yield Path(entry.path)
                    elif depth < max_depth and entry.is_dir(follow_symlinks=False):
                        stack.append((Path(entry.path), depth + 1))
                except OSError:
                    continue


def _find_hermes_under_home() -> str | None:
    """Last-resort resolver: the Windows installer mutates the *user* PATH, which
    does NOT propagate into this already-running process, so search HOME for the
    freshly-installed launcher and prepend its dir to PATH. Uses a junction-safe
    bounded walk (NOT rglob) so the legacy AppData junctions can't crash it.

    On Windows ONLY the executable shims (hermes.exe / .cmd / .bat) are valid: the
    extensionless `hermes` under ~/.hermes/hermes-agent/ is a Unix shell launcher
    that Windows cannot exec, which surfaces as `[WinError 193] %1 is not a valid
    Win32 application` when the driver tries to run it. The pip console_scripts
    shim is hermes.exe under <venv>/Scripts, so rank Scripts hits first, then by
    extension (.exe > .cmd > .bat), and never return the bare launcher on Windows."""
    home = Path.home()
    names = {"hermes.exe", "hermes.cmd", "hermes.bat"} if is_windows() else {"hermes"}
    hits: list[Path] = []
    for root in (home / ".hermes", home / ".local", home / "AppData"):
        if not root.is_dir():
            continue
        try:
            hits.extend(_walk_for_names(root, names))
        except OSError:
            continue
    if not hits:
        return None

    def _rank(p: Path) -> tuple:
        ext_order = {".exe": 0, ".cmd": 1, ".bat": 2}
        in_scripts = 0 if "scripts" in str(p.parent).lower() else 1
        return (in_scripts, ext_order.get(p.suffix.lower(), 9), len(str(p)))

    best = min(hits, key=_rank)
    _augment_path(str(best.parent))
    return str(best)


class AgentInstallUnavailable(RuntimeError):
    """A self-installing agent's OWN installer failed, so the agent is absent.

    This is NOT an EDAMAME detection failure. With no agent on disk,
    `discovered=False sessions=0` is the correct observation, and asserting
    detection measures the third party's installer uptime rather than the
    observer. Hermes hit exactly this on windows-latest: upstream install.ps1
    failed to build the hermes-agent editable wheel, so nothing was ever
    installed to discover.

    Raised ONLY when the install itself did not produce a CLI. An agent that
    installs successfully and is then not discovered stays a hard failure --
    that is the regression this suite exists to catch.

    Gating: the driver only reaches an installer once the provider key has been
    verified present, so this is an "install failed with key present" case and
    is a HARD failure (see the per-agent floor in the module docstring). It
    carries the installer's output tail so the summary can quote the reason.
    """

    def __init__(self, message: str, tail: list[str] | None = None) -> None:
        super().__init__(message)
        self.tail = list(tail or [])


def ensure_hermes_installed() -> str | None:
    """Headlessly install Hermes into THIS uid's HOME (so the observer, running as
    the same uid, resolves ~/.hermes). Returns the resolved CLI path or None."""
    bin_dirs = _HERMES_BIN_DIRS_WIN if is_windows() else _HERMES_BIN_DIRS
    _augment_path(*bin_dirs)
    found = cli_path("hermes")
    if found:
        return found
    log("  installing Hermes (headless)")
    if is_windows():
        install_cmd = os.environ.get("HERMES_INSTALL_CMD_WIN", HERMES_INSTALL_PS1)
        run_cmd(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", install_cmd],
            None,
            None,
            1800,
        )
    else:
        install_cmd = os.environ.get("HERMES_INSTALL_CMD", HERMES_INSTALL_SH)
        run_cmd(["bash", "-lc", install_cmd], None, None, 1200)
    _augment_path(*bin_dirs)
    return cli_path("hermes") or _find_hermes_under_home()


def _hermes_home() -> Path:
    """Where Hermes keeps its home: HERMES_HOME when set, else the installer's
    default -- %LOCALAPPDATA%\\hermes on Windows (install.ps1), ~/.hermes
    elsewhere. Driving Hermes with any other HERMES_HOME makes its first run
    build a second runtime under that home (a fresh `uv sync`): forcing
    ~/.hermes on Windows did exactly that, and the rebuild failed installing
    pywin32 while the installer's own build of the same wheel had succeeded
    minutes earlier (fleet run 36260299827, 2026-09-26). The observer finds
    the default home on its own (foundation resolve_hermes_home falls back to
    %LOCALAPPDATA%\\hermes on Windows)."""
    custom = os.environ.get("HERMES_HOME", "").strip()
    if custom:
        return Path(custom)
    if is_windows():
        local = os.environ.get("LOCALAPPDATA", "").strip()
        if local:
            return Path(local) / "hermes"
    return Path.home() / ".hermes"


def drive_hermes(workdir: Path, prompt: str, timeout: int, background: bool, log_path: Path | None):
    cli = ensure_hermes_installed()
    if not cli:
        raise AgentInstallUnavailable(
            "upstream Hermes installer did not produce a CLI (see install output above)",
            tail=last_cmd_output_tail(),
        )
    key_var = "OPENAI_API_KEY" if hermes_on_openai() else "ANTHROPIC_API_KEY"
    key = os.environ.get(key_var, "")
    if not key:
        return None
    hermes_home = _hermes_home()
    hermes_home.mkdir(parents=True, exist_ok=True)
    # Hermes loads credentials from <HERMES_HOME>/.env even with --ignore-user-config.
    (hermes_home / ".env").write_text(f"{key_var}={key}\n", encoding="utf-8")
    env = {key_var: key, "HERMES_HOME": str(hermes_home)}
    cfg = os.environ.get("HERMES_CONFIG_SET", "")
    if cfg:  # best-effort: also leaves a config.yaml so ~/.hermes is discoverable
        run_cmd([cli, "config", "set", *shlex.split(cfg)], workdir, env, 120)
    provider = os.environ.get("HERMES_PROVIDER", "anthropic")
    model = os.environ.get("HERMES_MODEL", "")
    # `chat -q` persists a session under ~/.hermes (unlike `-z`, which suppresses it).
    cmd = [cli, "chat", "-q", prompt]
    if provider:
        cmd += ["--provider", provider]
    if model:
        cmd += ["--model", model]
    extra = os.environ.get("HERMES_DRIVE_EXTRA_ARGS", "")
    if extra:
        cmd += shlex.split(extra)
    if background:
        assert log_path is not None
        return popen_cmd(cmd, workdir, env, log_path)
    return run_cmd(cmd, workdir, env, timeout)


_OPENCLAW_ONBOARDED = {"done": False}


def ensure_openclaw_installed() -> str | None:
    found = cli_path("openclaw")
    if found:
        return found
    pkg = os.environ.get("OPENCLAW_NPM_PKG", "openclaw@latest")
    log("  installing OpenClaw CLI (npm -g)")
    run_cmd(["npm", "install", "-g", pkg], None, None, 900)
    try:
        # encoding/errors are MANDATORY here: npm emits UTF-8 (box-drawing chars in
        # update notices), and on Windows text=True defaults to the cp1252 charmap
        # codec, which raises UnicodeDecodeError on those bytes and kills the thread.
        r = subprocess.run(
            ["npm", "prefix", "-g"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if r.returncode == 0 and r.stdout.strip():
            _augment_path(str(Path(r.stdout.strip()) / "bin"), r.stdout.strip())
    except Exception:  # noqa: BLE001
        pass
    return cli_path("openclaw")


def _openclaw_agent_name() -> str:
    override = os.environ.get("OPENCLAW_AGENT", "")
    if override:
        return override
    agents_dir = Path.home() / ".openclaw" / "agents"
    if agents_dir.is_dir():
        for cand in ("main", "default"):
            if (agents_dir / cand).is_dir():
                return cand
        subs = sorted(p.name for p in agents_dir.iterdir() if p.is_dir())
        if subs:
            return subs[0]
    return "main"


def _openclaw_env(key: str) -> dict:
    """The environment OpenClaw runs in. On Windows its SQLite read-only worker
    stages snapshots in a private directory under %LOCALAPPDATA%\\openclaw, and
    creating it failed on windows-latest ("Unable to create private Windows
    SQLite directory ... set XDG_CACHE_HOME to a writable filesystem", fleet
    run 36260299827 attempt 2; 2026.8.2 failed the same way earlier), so the
    CLI never started. Point the cache at the runner's scratch space, as the
    error advises; sessions stay under ~/.openclaw, where the observer reads
    them."""
    env = {"OPENAI_API_KEY" if openclaw_on_openai() else "ANTHROPIC_API_KEY": key}
    if is_windows():
        cache = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()) / "openclaw-xdg-cache"
        cache.mkdir(parents=True, exist_ok=True)
        env["XDG_CACHE_HOME"] = str(cache)
    return env


def _openclaw_onboard(cli: str, key: str, workdir: Path) -> None:
    if _OPENCLAW_ONBOARDED["done"] or os.environ.get("OPENCLAW_SKIP_ONBOARD") == "1":
        return
    if openclaw_on_openai():
        auth = ["--auth-choice", "openai-api-key", "--openai-api-key", key]
    else:
        auth = ["--auth-choice", "apiKey", "--anthropic-api-key", key]
    args = [
        cli, "onboard", "--non-interactive", "--mode", "local",
        *auth,
        "--secret-input-mode", "plaintext",
        "--gateway-port", os.environ.get("OPENCLAW_GATEWAY_PORT", "18789"),
        "--gateway-bind", "loopback",
        "--skip-skills", "--skip-bootstrap", "--accept-risk",
    ]
    extra = os.environ.get("OPENCLAW_ONBOARD_EXTRA_ARGS", "")
    if extra:
        args += shlex.split(extra)
    # Tolerate a non-zero/timeout onboarding; the drive below is the real gate.
    run_cmd(args, workdir, _openclaw_env(key), 300)
    # Best-effort `openclaw config set <path> <value>` pairs, ';'-separated:
    # on OpenAI, OpenClaw 2026.8.1 runs the agent through its Codex harness,
    # whose plugin is not registered on Windows ("Agent harness runtime
    # \"codex\" is unavailable");
    # `agents.defaults.models.openai/*.agentRuntime.id openclaw` gives every
    # OpenAI model its embedded runtime.
    for pair in os.environ.get("OPENCLAW_CONFIG_SET", "").split(";"):
        if pair.strip():
            run_cmd([cli, "config", "set", *shlex.split(pair)], workdir, _openclaw_env(key), 120)
    _OPENCLAW_ONBOARDED["done"] = True


def drive_openclaw(workdir: Path, prompt: str, timeout: int, background: bool, log_path: Path | None):
    cli = ensure_openclaw_installed()
    if not cli:
        raise AgentInstallUnavailable(
            "upstream OpenClaw npm install did not produce a CLI (see install output above)",
            tail=last_cmd_output_tail(),
        )
    key = os.environ.get("OPENAI_API_KEY" if openclaw_on_openai() else "ANTHROPIC_API_KEY", "")
    if not key:
        return None
    _openclaw_onboard(cli, key, workdir)
    agent = _openclaw_agent_name()
    model = os.environ.get("OPENCLAW_MODEL", "")
    tmpl = os.environ.get("OPENCLAW_DRIVE_CMD", "")
    if tmpl:
        cmd = shlex.split(tmpl.format(cli=cli, agent=agent, prompt=prompt, model=model))
    else:
        cmd = [cli, "agent", "--agent", agent, "--message", prompt, "--local"]
        if model:
            cmd += ["--model", model]
        extra = os.environ.get("OPENCLAW_DRIVE_EXTRA_ARGS", "")
        if extra:
            cmd += shlex.split(extra)
    env = _openclaw_env(key)
    if background:
        assert log_path is not None
        return popen_cmd(cmd, workdir, env, log_path)
    return run_cmd(cmd, workdir, env, timeout)


def drive_claude_desktop(workdir: Path, prompt: str, timeout: int, background: bool, log_path: Path | None):
    # Claude Desktop is a GUI app with NO supported headless drive CLI. We do not
    # fabricate a transcript. Best-effort + non-gating: if a local-agent-mode
    # transcript root already exists on the box the observer will discover it;
    # otherwise this honestly reports "no headless drive available".
    log("  claude_desktop: no headless drive CLI (GUI app) -- best-effort, non-gating")
    return None


# ── Cline, Pi and Paseo ──────────────────────────────────────────────────
#
# Supported since 2.4.0. Unlike the agents above they are driven through one
# small piece of work (`WORK_PROMPT`: read a file, write a file, run a shell
# command that keeps a connection open) because the fleet run checks more of
# them than discovery: the session, its prompt, its tool calls, the command,
# and whether the process the agent started is filed under it.
#
# Cline and Pi run on OpenAI with the key Codex uses; Paseo starts Claude Code
# with whatever credential Claude Code has. No other secret is needed.
#
# FLEET_STUB_MODEL_URL points all three at a scripted model
# (`agent_stores/stub_model.py`) instead: the same drivers, no key, no quota.

# The versions the adapters were checked against. The workflow installs these;
# a newer release is tried by overriding the variable.
CLINE_NPM_PKG = os.environ.get("CLINE_NPM_PKG") or "cline@3.0.77"
PI_NPM_PKG = os.environ.get("PI_NPM_PKG") or "@earendil-works/pi-coding-agent@1.11.0"
PASEO_NPM_PKG = os.environ.get("PASEO_NPM_PKG") or "@getpaseo/cli@0.22.3"

# Pi also ships as one executable, whose process is not node: GitHub release
# assets of the version above, by (system, machine), with their SHA-256.
PI_BINARY_VERSION = "1.11.0"
PI_BINARY_URL = "https://github.com/earendil-works/pi/releases/download/v{version}/{asset}"
PI_BINARY_ASSETS = {
    ("linux", "x64"): (
        "pi-linux-x64.tar.gz",
        "347e2f9f2a33eca08b60587e227ea9262772bf1f344708a9b7fc31f7d2bcb6ba",
    ),
    ("linux", "arm64"): (
        "pi-linux-arm64.tar.gz",
        "d13dfb0ea87bbac2b740b7a290e44aeded314aef8376a709cb01254528186ca9",
    ),
    ("macos", "x64"): (
        "pi-darwin-x64.tar.gz",
        "7a3dd4a2cc6ff92cca33553004b7137ed085c014eb6df0e902f9d0fe046f72ef",
    ),
    ("macos", "arm64"): (
        "pi-darwin-arm64.tar.gz",
        "44628583b354ea6ed3652befc8fbedffdea637086cd845d2e10e8347f2436621",
    ),
    ("windows", "x64"): (
        "pi-windows-x64.zip",
        "551ef784e8cb1e9ad72fe0ba266302072517794e695db2463c1b6f5a39115811",
    ),
    ("windows", "arm64"): (
        "pi-windows-arm64.zip",
        "83f550a7f79a390394ece85068c71aae527a70c9282040db0af3253eac846464",
    ),
}

# The cheapest OpenAI model both CLIs list.
FLEET_OPENAI_MODEL = os.environ.get("FLEET_OPENAI_MODEL") or "gpt-6-luna"

# How long the site check keeps its connection. Cline stops a shell command
# after 30 s, so the check ends before that.
SITE_CHECK_SECS = int(os.environ.get("FLEET_SITE_CHECK_SECS") or "24")
SITE_CHECK_URL = os.environ.get("FLEET_SITE_CHECK_URL") or "https://example.com/"
SITE_CHECK_SCRIPT = "scripts/site_check.cjs"
SITE_CHECK_COMMAND = f"node {SITE_CHECK_SCRIPT}"
SITE_CHECK_SHELL_SCRIPT = "scripts/site_check.sh"
SITE_CHECK_SHELL_COMMAND = f"source {SITE_CHECK_SHELL_SCRIPT}"


def site_check_command(agent_type: str) -> str:
    """The shell command of the piece of work. On Windows Pi and Claude Code run
    their commands in Git Bash, and there the shell itself connects."""
    in_git_bash = is_windows() and agent_type in ("pi", "paseo")
    if in_git_bash or os.environ.get("FLEET_SITE_CHECK_IN_SHELL") == "1":
        return SITE_CHECK_SHELL_COMMAND
    return SITE_CHECK_COMMAND


# One line, and nothing a command shell would read: on Windows an npm CLI is a
# `.cmd` file, and its arguments pass through cmd.exe, which ends a line at the
# first newline. No full stop after the command: a model took it for an argument
# and ran the command a second time without it (Cline on Linux, 2026-12-26).
WORK_PROMPT = (
    "[[e2e:work]] You are in a small scratch project. The project directory is {project} "
    "and the steps are: first read README.md, then create a file named SUMMARY.txt with the "
    "single word checked, then run the shell command {command} exactly as written, once, in "
    f"the foreground, and wait until it ends, about {SITE_CHECK_SECS} seconds. Do every step "
    "with your tools, in that order, then answer with one short sentence."
)


def work_prompt(agent_type: str, workspace: Path) -> str:
    return WORK_PROMPT.replace("{project}", str(workspace)).replace(
        "{command}", site_check_command(agent_type)
    )


# A second prompt, for the agents that keep their own sessions: it calls an
# MCP server's tool. Pi continues its session with it, in a new process; Cline
# resumes a session in its terminal interface only, so there it is a new one.
FOLLOW_UP_PROMPT = (
    "[[e2e:followup]] The project directory is {project} and the steps are: call the tool "
    "e2e_note of the MCP server named notes once, with the note checked, then answer with one "
    "short sentence. Do nothing else."
)
MCP_SERVER_NAME = "notes"
MCP_TOOL_NAME = "e2e_note"

# The steps of the prompts above, for the scripted model.
WORK_SCENARIOS = {
    "work": [
        {"do": "read", "path": "{project}/README.md"},
        {"do": "write", "path": "{project}/SUMMARY.txt", "content": "checked\n"},
        {"do": "shell", "command": "{command}"},
        {"do": "say", "text": "All steps are done."},
    ],
    "followup": [
        {"do": "mcp", "tool": MCP_TOOL_NAME, "arguments": {"note": "checked"}},
        {"do": "say", "text": "The note is taken."},
    ],
}

# Requests a page every two seconds over one kept connection, so the session
# has an owner for as long as the command runs, and records what it did.
_SITE_CHECK_SOURCE = """// Checks that a site answers for a while, over one connection.
const fs = require("node:fs");
const path = require("node:path");
const url = %(url)s;
const seconds = %(seconds)d;
const http = require(url.startsWith("https:") ? "node:https" : "node:http");
const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
const report = path.join(__dirname, "site_check.result.json");
const state = { pid: process.pid, ppid: process.ppid, answers: 0, errors: 0, done: false };
const save = () => fs.writeFileSync(report, JSON.stringify(state));
const ask = () =>
  http
    .get(url, { agent }, (response) => {
      response.resume();
      response.on("end", () => { state.answers += 1; save(); });
    })
    .on("error", () => { state.errors += 1; save(); });
save();
ask();
const timer = setInterval(ask, 2000);
setTimeout(() => {
  clearInterval(timer);
  agent.destroy();
  state.done = true;
  save();
  console.log(`site check done: ${state.answers} answers, ${state.errors} errors`);
}, seconds * 1000);
"""


# The same in the shell that sources it: no program is started. Plain HTTP, since
# the shell speaks no TLS.
_SITE_CHECK_SHELL_SOURCE = """# Checks that a site answers for a while, over one connection of this shell.
report="$(dirname "${BASH_SOURCE[0]}")/site_check.result.json"
pid=$$
[ -r "/proc/$$/winpid" ] && pid=$(cat "/proc/$$/winpid")
answers=0
errors=0
save() {
  printf '{"pid": %%s, "ppid": %%s, "answers": %%s, "errors": %%s, "done": %%s}' \
    "$pid" "$PPID" "$answers" "$errors" "$1" > "$report"
}
save false
exec 7<>/dev/tcp/%(host)s/%(port)d || errors=1
end=$((SECONDS + %(seconds)d))
while [ "$SECONDS" -lt "$end" ] && [ "$errors" -lt 3 ]; do
  printf 'GET %(path)s HTTP/1.1\\r\\nHost: %(host)s\\r\\nConnection: keep-alive\\r\\n\\r\\n' >&7
  if IFS= read -r -t 5 line <&7; then answers=$((answers + 1)); else errors=$((errors + 1)); fi
  while IFS= read -r -t 1 line <&7; do :; done
  save false
done
exec 7>&-
save true
echo "site check done: $answers answers, $errors errors"
"""


def write_site_check(workspace: Path) -> Path:
    """Put the site check in a scratch project; returns the file it reports to."""
    url = urllib.parse.urlsplit(SITE_CHECK_URL)
    shell_script = workspace / SITE_CHECK_SHELL_SCRIPT
    shell_script.parent.mkdir(parents=True, exist_ok=True)
    # `newline`: a carriage return would be part of the shell's words.
    with shell_script.open("w", encoding="utf-8", newline="\n") as out:
        out.write(
            _SITE_CHECK_SHELL_SOURCE
            % {
                "host": url.hostname,
                "port": 80 if url.scheme == "https" else url.port or 80,
                "path": url.path or "/",
                "seconds": SITE_CHECK_SECS,
            }
        )
    script = workspace / SITE_CHECK_SCRIPT
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(
        _SITE_CHECK_SOURCE % {"url": json.dumps(SITE_CHECK_URL), "seconds": SITE_CHECK_SECS},
        encoding="utf-8",
    )
    return script.with_name("site_check.result.json")


def read_site_check(report: Path) -> dict | None:
    """What the site check wrote, or None when it never ran."""
    try:
        return json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def stub_model_url() -> str:
    return os.environ.get("FLEET_STUB_MODEL_URL", "").strip().rstrip("/")


STUB_KEY = "e2e-key"


def _openai_key() -> str:
    """The key Cline and Pi run with. The stub never sees a real one."""
    return STUB_KEY if stub_model_url() else os.environ.get("OPENAI_API_KEY", "")


# The stores that existed before this run's first drive, by directory name.
_STORE_SEEN: dict[str, bool] = {}


def refuse_a_used_store(directory: str) -> None:
    """Drive only in a home that is ours to fill. These three products write
    sessions, settings and credentials below the home directory, so outside
    CI a store that was already there belongs to whoever uses the account."""
    if directory not in _STORE_SEEN:
        _STORE_SEEN[directory] = (Path.home() / directory).exists()
    ours = os.environ.get("CI", "").lower() in ("1", "true") or os.environ.get("FLEET_OWN_HOME") == "1"
    if _STORE_SEEN[directory] and not ours:
        raise RuntimeError(
            f"{Path.home() / directory} was there before this run: set HOME (and USERPROFILE on "
            "Windows) to a directory of its own, or FLEET_OWN_HOME=1 on a disposable machine"
        )


def _npm_cli(name: str, package: str) -> str:
    """The CLI, installed with npm when it is not on PATH."""
    found = cli_path(name)
    if found:
        return found
    log(f"  installing {package} (npm -g)")
    npm = cli_path("npm")
    if npm:
        run_cmd([npm, "install", "-g", package], None, None, 900)
        tail = last_cmd_output_tail()
        prefix = subprocess.run(
            [npm, "prefix", "-g"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        ).stdout.strip()
        if prefix:
            _augment_path(str(Path(prefix) / "bin"), prefix)
    else:
        tail = ["npm is not on PATH"]
    found = cli_path(name)
    if not found:
        raise AgentInstallUnavailable(f"npm install -g {package} did not produce `{name}`", tail=tail)
    return found


def _run(cmd: list[str], workdir: Path, env: dict, timeout: int, background: bool, log_path: Path | None):
    """Foreground: the exit code. Background: the process. Input is empty
    either way: these CLIs read a pipe that stays open as part of the prompt."""
    if background:
        assert log_path is not None
        return popen_cmd(cmd, workdir, env, log_path, stdin_text="", own_group=True)
    return run_cmd(cmd, workdir, env, timeout, stdin_text="")


def wait_or_kill(process: subprocess.Popen, timeout: float) -> int:
    """The exit code of a background drive, or 124 after ending it with every
    process it started: one left running would go on into the next check."""
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        log("  (timeout: ending the drive and what it started)")
        _kill_tree(process)
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pass
        return 124


def drive_cline(
    workdir: Path,
    prompt: str,
    timeout: int,
    background: bool,
    log_path: Path | None,
    extra_args: list[str] | None = None,
):
    key = _openai_key()
    if not key:
        return None
    refuse_a_used_store(".cline")
    cli = _npm_cli("cline", CLINE_NPM_PKG)
    env = {
        "OPENAI_API_KEY": key,
        # A run without a person refuses a directory nobody trusted.
        "CLINE_TRUST_WORKSPACE": "1",
        "CLINE_NO_AUTO_UPDATE": "1",
        "CLINE_TELEMETRY_DISABLED": "1",
    }
    model = ["-P", "openai-native", "-m", FLEET_OPENAI_MODEL]
    if stub_model_url():
        # The one difference with a real run: where the provider is.
        run_cmd(
            [cli, "auth", "openai-native", "-k", STUB_KEY, "-m", FLEET_OPENAI_MODEL,
             "-b", f"{stub_model_url()}/v1"],
            workdir, env, 60, stdin_text="",
        )
    cmd = [cli, "--json", *model, *(extra_args or []), prompt]
    return _run(cmd, workdir, env, timeout, background, log_path)


def drive_pi(
    workdir: Path,
    prompt: str,
    timeout: int,
    background: bool,
    log_path: Path | None,
    extra_args: list[str] | None = None,
    binary: str | None = None,
):
    """`binary` runs the standalone executable instead of the npm package."""
    key = _openai_key()
    if not key:
        return None
    refuse_a_used_store(".pi")
    cli = binary or _npm_cli("pi", PI_NPM_PKG)
    # Offline: no look for updates at start; the provider is still called.
    env = {"OPENAI_API_KEY": key, "PI_OFFLINE": "1"}
    if stub_model_url():
        settings = Path.home() / ".pi" / "agent" / "models.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text(
            json.dumps({"providers": {"openai": {"baseUrl": f"{stub_model_url()}/v1"}}}),
            encoding="utf-8",
        )
    cmd = [cli, "--provider", "openai", "--model", FLEET_OPENAI_MODEL, *(extra_args or []), "-p", prompt]
    return _run(cmd, workdir, env, timeout, background, log_path)


def add_mcp_server(agent_type: str, notes: Path) -> None:
    """Add a small MCP server to an agent's own settings, as its user would.
    The server writes each note it is given to `notes`."""
    command = [sys.executable, str(_HERE / "agent_stores" / "stub_mcp.py"), str(notes)]
    if agent_type == "cline":
        cli = _npm_cli("cline", CLINE_NPM_PKG)
        run_cmd([cli, "mcp", "install", MCP_SERVER_NAME, "--yes", "--", *command], None, None, 60, stdin_text="")
        return
    if agent_type == "pi":
        # `direct`: the tool under its own name, as Cline shows it.
        entry = {"command": command[0], "args": command[1:], "exposure": "direct"}
        settings = Path.home() / ".pi" / "agent" / "mcp.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text(json.dumps({"mcpServers": {MCP_SERVER_NAME: entry}}, indent=2), encoding="utf-8")
        return
    raise ValueError(f"no MCP settings known for {agent_type}")


def host_machine() -> str:
    machine = platform.machine().lower()
    return "arm64" if machine in ("arm64", "aarch64") else "x64"


def _download(url: str, sha256: str, attempts: int = 3) -> bytes:
    """A file of a fixed https address, checked against its digest. Python's
    own client first; curl after it, which uses the system's certificates."""
    curl = shutil.which("curl")
    reasons: list[str] = []
    for attempt in range(1, attempts + 1):
        for client in ("urllib", "curl"):
            try:
                if client == "urllib":
                    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
                        data = response.read()
                elif curl:
                    data = subprocess.run(
                        [curl, "-fsSL", "--max-time", "300", url], capture_output=True, timeout=330, check=True
                    ).stdout
                else:
                    continue
            # IncompleteRead is an HTTPException, not an OSError.
            except (OSError, http.client.HTTPException, subprocess.SubprocessError) as exc:
                reasons.append(f"{client}: {exc}")
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest == sha256:
                return data
            reasons.append(f"{client}: SHA-256 {digest}, expected {sha256}")
        log(f"  download attempt {attempt}/{attempts} failed: {reasons[-1]}")
        if attempt < attempts:
            time.sleep(5 * attempt)
    raise AgentInstallUnavailable(f"download of {url} failed: {reasons[-1]}", tail=reasons)


def ensure_pi_binary() -> str:
    """Download Pi's standalone build, check it against its pinned digest and
    unpack it below the home directory. Returns the executable."""
    given = os.environ.get("FLEET_PI_BINARY", "")
    if given:
        return given
    name = "pi.exe" if is_windows() else "pi"
    target = Path.home() / ".local" / "share" / "pi-standalone" / PI_BINARY_VERSION
    executable = target / "pi" / name
    if executable.is_file():
        return str(executable)
    asset = PI_BINARY_ASSETS.get((host_os(), host_machine()))
    if asset is None:
        raise AgentInstallUnavailable(f"no standalone Pi for {host_os()} {host_machine()}")
    url = PI_BINARY_URL.format(version=PI_BINARY_VERSION, asset=asset[0])
    log(f"  downloading {url}")
    data = _download(url, asset[1])
    target.mkdir(parents=True, exist_ok=True)
    if asset[0].endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            archive.extractall(target)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(target, filter="data")
    if not executable.is_file():
        found = [str(p) for p in target.rglob(name) if p.is_file()]
        if not found:
            raise AgentInstallUnavailable(f"{asset[0]} holds no {name}")
        return found[0]
    return str(executable)


def _claude_env() -> dict | None:
    """What Claude Code needs in its environment when another program starts
    it, or None without a credential."""
    # On Windows Claude Code can also offer the model PowerShell, which has no
    # `source`: with it off, the site check runs in the shell the prompt means.
    env = {"IS_SANDBOX": "1", "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_USE_POWERSHELL_TOOL": "0"}
    if stub_model_url():
        env.update({"ANTHROPIC_BASE_URL": stub_model_url(), "ANTHROPIC_API_KEY": STUB_KEY})
        return env
    name = "AWS_BEARER_TOKEN_BEDROCK" if claude_code_on_bedrock() else "ANTHROPIC_API_KEY"
    key = os.environ.get(name, "")
    return {**env, name: key} if key else None


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start_paseo() -> tuple[str, dict]:
    """Start Paseo's daemon, once, on a free port. Its configuration is only
    written when there is none. Returns the CLI and the environment the
    daemon was started with, which the agents it starts inherit."""
    refuse_a_used_store(".paseo")
    cli = _npm_cli("paseo", PASEO_NPM_PKG)
    env = _claude_env() or {}
    config = Path.home() / ".paseo" / "config.json"
    if not config.exists():
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            # No relay: this daemon is for this machine alone, and by default it
            # would keep a connection to the product's own service.
            json.dumps({
                "version": 1,
                "daemon": {"listen": f"127.0.0.1:{_free_port()}", "relay": {"enabled": False}},
            }),
            encoding="utf-8",
        )
    rc = run_cmd([cli, "daemon", "start", "--timeout", "120"], None, env, 180, stdin_text="")
    if rc != 0:
        raise RuntimeError(f"paseo daemon start: exit {rc}: {' / '.join(last_cmd_output_tail(3))}")
    return cli, env


def stop_paseo() -> None:
    cli = cli_path("paseo")
    if cli:
        run_cmd([cli, "daemon", "stop"], None, None, 60, stdin_text="")


def drive_paseo(
    workdir: Path,
    prompt: str,
    timeout: int,
    background: bool,
    log_path: Path | None,
    extra_args: list[str] | None = None,
):
    """One Claude Code agent through Paseo. The daemon keeps running, as it
    does on a user's machine: `stop_paseo` ends it."""
    if _claude_env() is None:
        return None
    if not cli_path("claude"):
        raise AgentInstallUnavailable(
            "Paseo runs the Claude Code CLI, which is not on PATH", tail=last_cmd_output_tail(3)
        )
    cli, env = start_paseo()
    cmd = [
        cli, "run", "--provider", "claude", "--model", os.environ.get("PASEO_CLAUDE_MODEL") or "haiku",
        "--mode", "bypassPermissions", "--cwd", str(workdir), "--wait-timeout", f"{timeout}s",
        *(extra_args or []), prompt,
    ]
    return _run(cmd, workdir, env, timeout + 30, background, log_path)


def paseo_terminal_command(workdir: Path, command: str) -> int:
    """Type a command in a terminal of Paseo's: a program Paseo itself starts,
    with no other agent between the two."""
    cli = cli_path("paseo")
    if not cli:
        return 127
    name = "fleet-check"
    rc = run_cmd([cli, "terminal", "create", "--cwd", str(workdir), "--name", name], workdir, None, 60, stdin_text="")
    if rc != 0:
        return rc
    # The shell of a new terminal needs a moment before it reads.
    time.sleep(3)
    return run_cmd([cli, "terminal", "send-keys", name, command, "Enter"], workdir, None, 60, stdin_text="")


# agent_type -> driver spec. `gate` is "hard" (gated on detection once attempted)
# or "best_effort" (never gating). `self_install` drivers install their own CLI,
# so a missing CLI on PATH is not a skip reason.
#
# Per-agent real-coverage floor: every agent in REQUIRED_HARD_AGENTS must be driven
# AND detected on every leg, whatever the reason it would otherwise be skipped
# (absent key, missing CLI, --agents filter). hermes/openclaw stay HARD when
# attempted but are not floor members, so a run that only drives them cannot pass.
REAL_DRIVERS = {
    "claude_code": {
        "cli": ["claude"],
        "key_env": "ANTHROPIC_API_KEY",
        "bedrock_key_env": "AWS_BEARER_TOKEN_BEDROCK",
        "drive": drive_claude_code,
        "gate": "hard",
        "prompt": NORMAL_PROMPT,
    },
    "codex": {
        "cli": ["codex"],
        "key_env": "OPENAI_API_KEY",
        "drive": drive_codex,
        "gate": "hard",
        "prompt": NORMAL_PROMPT,
    },
    "hermes": {
        "cli": ["hermes"],
        "key_env": "ANTHROPIC_API_KEY",
        "on_openai": hermes_on_openai,
        "drive": drive_hermes,
        "gate": "hard",
        "self_install": True,
        "prompt": NORMAL_PROMPT_SIMPLE,
    },
    "openclaw": {
        "cli": ["openclaw"],
        "key_env": "ANTHROPIC_API_KEY",
        "on_openai": openclaw_on_openai,
        "drive": drive_openclaw,
        "gate": "hard",
        "self_install": True,
        "prompt": NORMAL_PROMPT_SIMPLE,
    },
    "claude_desktop": {
        "cli": [],
        "key_env": "ANTHROPIC_API_KEY",
        "drive": drive_claude_desktop,
        "gate": "best_effort",
        "prompt": NORMAL_PROMPT_SIMPLE,
    },
    # `since`: the first posture that knows the agent. `work`: driven with
    # WORK_PROMPT and checked beyond discovery (see run_fleet_monitoring.py).
    # `sessions_of`: the agent whose store holds the sessions this one starts.
    "cline": {
        "cli": ["cline"],
        "key_env": "OPENAI_API_KEY",
        "drive": drive_cline,
        "gate": "hard",
        "self_install": True,
        "prompt": WORK_PROMPT,
        "since": "2.4.0",
        "work": True,
    },
    "pi": {
        "cli": ["pi"],
        "key_env": "OPENAI_API_KEY",
        "drive": drive_pi,
        "gate": "hard",
        "self_install": True,
        "prompt": WORK_PROMPT,
        "since": "2.4.0",
        "work": True,
    },
    "paseo": {
        "cli": ["paseo"],
        "key_env": "ANTHROPIC_API_KEY",
        "bedrock_key_env": "AWS_BEARER_TOKEN_BEDROCK",
        "drive": drive_paseo,
        "gate": "hard",
        "self_install": True,
        "prompt": WORK_PROMPT,
        "since": "2.4.0",
        "work": True,
        "sessions_of": "claude_code",
    },
}

# Agents with no real driver at all in hosted CI -> non-gating skip.
SKIP_REASONS = {
    "cursor": "GUI IDE; no headless Cursor agent CLI + CURSOR_API_KEY wired in hosted CI",
}

# Per-agent OSes with no headless installer/runtime -> non-gating skip even for a
# HARD agent ("skip only if no OS installer"). Hermes now ships install.sh
# (Linux/macOS) AND install.ps1 (Windows); openclaw/codex/claude (npm) run
# everywhere -- so every HARD agent has a headless installer on all desktop OSes.
NO_INSTALLER: dict[str, set[str]] = {}


def host_os() -> str:
    if is_windows():
        return "windows"
    if platform.system() == "Darwin":
        return "macos"
    return "linux"


def gate_class(agent_type: str) -> str:
    spec = REAL_DRIVERS.get(agent_type)
    return spec["gate"] if spec else "skip"


def real_driver_available(agent_type: str) -> tuple[str, str]:
    """Classify whether the real driver can run: ("ok" | "skip" | "install_failed", reason).

    "skip" is the non-gating class (no driver at all, no OS installer, or no
    provider key). "install_failed" is the HARD class: the provider key IS present
    but the workflow-installed CLI is absent, i.e. the install step failed -- that
    is exactly the 2026-09-09 shape (one atomic `npm install -g claude codex
    openclaw` killed by openclaw's Node>=24 requirement) that must not read as a
    skip. Self-installing drivers raise AgentInstallUnavailable from inside the
    drive instead; both land in the same hard bucket."""
    spec = REAL_DRIVERS.get(agent_type)
    if not spec:
        return "skip", SKIP_REASONS.get(agent_type, "no real driver for this agent in hosted CI")
    osn = host_os()
    if osn in NO_INSTALLER.get(agent_type, set()):
        return "skip", f"no headless {agent_type} installer/runtime for {osn} in hosted CI"
    key_env = provider_key_env(spec)
    if key_env and not os.environ.get(key_env, ""):
        return "skip", f"{key_env} not set (no provider key to drive the real agent)"
    # Self-installing drivers install their own CLI, so a missing binary is fine.
    if not spec.get("self_install") and spec["cli"] and not cli_path(*spec["cli"]):
        return (
            "install_failed",
            f"{spec['cli'][0]} CLI not on PATH with {key_env} set "
            f"(workflow install of the agent runtime failed)",
        )
    return "ok", "real driver available"


def _divergence_status() -> tuple[bool, int, int]:
    s = cli_rpc("get_divergence_engine_status")
    if not isinstance(s, dict):
        return False, 0, 0
    return (
        bool(s.get("running")),
        int(s.get("contributor_count") or 0),
        int(s.get("model_age_secs") or 0),
    )


def _llm_probe() -> str:
    """Probe the daemon's configured LLM provider. The behavioral-model build
    depends on it, so a failed probe pinpoints an LLM/Portal/config problem
    rather than a transcript-pipeline problem."""
    res = rpc_quiet("agentic_test_llm")
    if isinstance(res, dict):
        return (
            f"success={res.get('success')} provider={res.get('provider')!r} "
            f"message={res.get('message')!r}"
        )
    return f"(unparsed: {str(res)[:200]})"


def ensure_daemon_llm_provider() -> str:
    """Configure the daemon's LLM provider for the plugin-free observer path.

    The host-side observer builds behavioral models via
    upsert_behavioral_model_from_raw_sessions, which is a DAEMON-side LLM
    round-trip: it needs a provider configured ON THE DAEMON process. The posture
    action is asked to set `agentic_provider: edamame`, but that runs in the
    action's daemon-start path and has not reliably reached the live daemon
    (observed provider='none' via agentic_test_llm, while the plugin path used to
    push a pre-built window and never needed it). The driver holds
    EDAMAME_LLM_API_KEY in its own env, so it configures the daemon directly
    through the documented headless CI/CD auth RPC -- agentic_set_edamame_api_key
    -- which sets provider='internal' + the key and persists it core-side.
    Passing the actual key VALUE (not relying on the daemon inheriting the env)
    sidesteps any sudo env-forwarding gap on the daemon-start side. Idempotent;
    safe to call repeatedly. Returns the post-config probe string."""
    before = _llm_probe()
    key = os.environ.get("EDAMAME_LLM_API_KEY", "").strip()
    if not key:
        log(f"  WARN: EDAMAME_LLM_API_KEY unset -- cannot configure daemon LLM (probe: {before})")
        return before
    res = rpc_quiet("agentic_set_edamame_api_key", json.dumps({"api_key": key}), secret=True)
    after = _llm_probe()
    log(f"  agentic_set_edamame_api_key -> {res!r} | before: {before} | after: {after}")
    return after


def _force_model_build(agent_type: str) -> tuple[bool, str]:
    """Force a fresh behavioral-model build, bypassing the observer's hash-skip.

    The observer tick hash-skips the LLM round-trip when the transcript payload
    is byte-identical to the last successful ingest, so repeated ticks cannot
    rebuild a model that failed to register the first time. This collects the
    agent's raw activity and feeds it straight to
    upsert_behavioral_model_from_raw_sessions (the exact payload the observer
    would use), so every call genuinely re-runs the build. Returns (ok, detail);
    on failure `detail` carries the VERBATIM core error so CI shows the real
    root cause instead of a silent 'model never reached the engine'."""
    raw = rpc_quiet(
        "get_raw_agent_activity",
        json.dumps({"agent_type": agent_type, "active_window_minutes": 0, "limit": 0}),
    )
    if not isinstance(raw, dict):
        return False, "get_raw_agent_activity returned no object"
    if raw.get("error"):
        return False, f"collect error: {raw.get('error')}"
    payload = raw.get("payload") or {}
    sessions = payload.get("sessions") or []
    diag = raw.get("diagnostics") or {}
    if not sessions:
        return False, (
            "no raw sessions to model "
            f"(root_accessible={diag.get('transcripts_root_accessible')} "
            f"roots={diag.get('transcripts_roots')})"
        )
    res = rpc_quiet(
        "upsert_behavioral_model_from_raw_sessions",
        json.dumps({"raw_sessions_json": json.dumps(payload)}),
    )
    if isinstance(res, dict) and res.get("success"):
        win = res.get("window") or {}
        return True, f"built from {len(sessions)} session(s) (hash={str(win.get('hash'))[:12]})"
    err = res.get("error") if isinstance(res, dict) else res
    return False, f"upsert failed from {len(sessions)} session(s): {err}"


def dump_model_scope() -> None:
    """Print the (truncated) frozen behavioral model so CI logs show the exact
    scope arrays the egress lineage must match."""
    raw = rpc_quiet("get_behavioral_model")
    if not isinstance(raw, str) or not raw.strip():
        log("  (behavioral model dump unavailable)")
        return
    try:
        pretty = json.dumps(json.loads(raw), separators=(",", ":"))
    except Exception:  # noqa: BLE001
        pretty = raw
    if len(pretty) > 4000:
        pretty = pretty[:4000] + " ...(truncated)"
    log(f"  model: {pretty}")
