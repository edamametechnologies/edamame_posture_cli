#!/usr/bin/env python3
"""What the fleet run checks of an agent driven with a piece of work.

An agent of `REAL_DRIVERS` with `work: True` (Cline, Pi, Paseo) is asked to
read a file, write a file and run a shell command that keeps one connection
open (`agent_harness.WORK_PROMPT`). The daemon must then know what the agent
did, from the agent's own store and from the host:

  session     the store's session of this run is read, once
  prompt      with the words the agent was given
  tool calls  and the tools it used
  command     and the shell command it ran
  process     the command's connection is filed under the agent that started
              it (`get_agent_subprocess_usage`)
  threat      `unsecured_<agent>` is raised while its observer is paused, and
              clears once it runs again where the daemon protects the agent
              fully (both engines on, a model operating)

Cline and Pi, which keep their own sessions, are then asked a second thing: to
call a tool of an MCP server that was added to their settings meanwhile. Pi
continues its session with it, Cline (which resumes a session in its terminal
interface only) starts a second one.

  second      both prompts are read, each once: Pi's in one session, Cline's in
              two
  mcp call    the call is among the session's
  mcp server  the server is in the daemon's list, under the agent

Each check has a status and a sentence that says what was seen, for a reader
who has the job summary and nothing else.

Nothing here writes a transcript. Imported by `run_fleet_monitoring.py`.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _dir in (HERE, HERE / "triggers", HERE.parent / "security" / "triggers", HERE.parent / "common"):
    if _dir.is_dir() and str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

from agent_harness import (  # noqa: E402
    FOLLOW_UP_PROMPT,
    MCP_SERVER_NAME,
    MCP_TOOL_NAME,
    REAL_DRIVERS,
    SITE_CHECK_COMMAND,
    SITE_CHECK_SECS,
    WORK_PROMPT,
    add_mcp_server,
    ensure_pi_binary,
    log,
    make_scratch_workspace,
    observer_tick,
    paseo_terminal_command,
    read_site_check,
    rpc_quiet,
    site_check_command,
    stop_paseo,
    wait_or_kill,
    work_prompt,
    write_site_check,
)
from sanitize_logs import redact  # noqa: E402

OK, WARN, FAIL = "OK", "WARN", "FAIL"

# In both forms of the command, and in no other command of a run.
SITE_CHECK_NAME = "scripts/site_check."

# The daemon answers a second reading of a store from the first for 15 s: a check
# of a finished session waits that long, or reads the session half done.
READING_KEPT_SECS = 16

# The daemon adds the owner of a connection to its session list about once a
# minute, so the process check goes on after the command ended.
PROCESS_WAIT_SECS = int(os.environ.get("FLEET_PROCESS_WAIT_SECS") or "120")


def tail_of(log_path: Path | None, lines: int = 12) -> list[str]:
    """The end of what a drive printed, redacted."""
    if log_path is None or not log_path.is_file():
        return []
    text = log_path.read_text(encoding="utf-8", errors="replace")
    kept = [line for line in text.splitlines() if line.strip()][-lines:]
    return [redact(line)[:300] for line in kept]


@dataclass
class Check:
    name: str
    status: str
    detail: str


@dataclass
class Work:
    """One drive: what was asked of which agent, and what came of it."""

    agent_type: str
    label: str
    workspace: Path
    exit_code: int | None = None
    # What the site check wrote: its pid, its parent's, its answers.
    site: dict | None = None
    # How often the agent was started, and how many sessions of it were read.
    attempts: int = 1
    sessions_read: int | None = None
    drive_log: Path | None = None
    checks: list[Check] = field(default_factory=list)

    def note(self, name: str, status: str, detail: str) -> None:
        detail = redact(detail)
        self.checks.append(Check(name, status, detail))
        log(f"  {status:<4} {self.label}: {name}: {detail}")

    @property
    def failed(self) -> bool:
        return any(check.status == FAIL for check in self.checks)

    def log_tail(self) -> list[str]:
        return tail_of(self.drive_log)


# ── What the daemon says ─────────────────────────────────────────────────


def usage_rows(agent_type: str) -> list[dict]:
    """The programs the daemon files under an agent."""
    usage = rpc_quiet("get_agent_subprocess_usage", json.dumps({"window_minutes": 0}))
    rows = usage.get("observations") if isinstance(usage, dict) else None
    return [r for r in rows or [] if isinstance(r, dict) and r.get("agent_type") == agent_type]


def site_check_sessions(pid: int | None) -> list[dict]:
    """The captured connections of the site check, whoever they were filed
    under: what to look at when the process check fails."""
    return [s["l7"] for s in connections_of(pid)]


def connections_of(pid: int | None) -> list[dict]:
    """The captured connections whose owner has this pid."""
    return [
        s for s in rpc_quiet("get_sessions") or []
        if isinstance(s, dict) and isinstance(s.get("l7"), dict) and pid and s["l7"].get("pid") == pid
    ]


def row_of(rows: list[dict], pid: int | None) -> dict | None:
    """The row that holds the site check's connection. The daemon keeps one row
    for an agent, a program and a destination, with the pid of any one of the
    connections in it and the time of the newest. So a model that runs the
    command twice, or a second drive of the same agent, can leave the row with
    the other run's pid: then the time says whose connection is in it."""
    for row in rows:
        if pid and row.get("pid") == pid:
            return row
    times = {
        str((s.get("stats") or {}).get("last_activity") or "")[:26] for s in connections_of(pid)
    } - {""}
    return next((row for row in rows if str(row.get("last_seen") or "")[:26] in times), None)


def lineage_of(l7: dict) -> str:
    """One line: the process, its parent and its grandparent as captured, each
    with its image and the start of its command line."""

    def one(prefix: str) -> str:
        name = l7.get(f"{prefix}process_name") or "?"
        path = l7.get(f"{prefix}process_path") or "?"
        argv = [str(word)[:80] for word in (l7.get(f"{prefix}cmd") or [])[:3]]
        return f"{name} [{path}] argv {argv}"

    return " <- ".join(one(prefix) for prefix in ("", "parent_", "grandparent_"))


def sessions_of(agent_type: str, must_answer: bool = False) -> list[dict]:
    """The sessions the daemon reads of an agent. `must_answer`: for a check
    that expects none, which a daemon that did not answer would pass."""
    # Named, since 0 is the observer's own window: the three newest of 30 minutes.
    raw = rpc_quiet(
        "get_raw_agent_activity",
        json.dumps({"agent_type": agent_type, "active_window_minutes": 240, "limit": 50}),
        timeout=90.0,
    )
    payload = raw.get("payload") if isinstance(raw, dict) else None
    sessions = payload.get("sessions") if isinstance(payload, dict) else None
    if must_answer and not isinstance(sessions, list):
        raise RuntimeError(f"the daemon did not answer for the sessions of {agent_type}")
    return [s for s in sessions or [] if isinstance(s, dict)]


def commands_in(session: dict) -> list[str]:
    """Every command the daemon read in a session. Some agents' commands are
    in the session's list, some in its tool events."""
    events = session.get("tool_events") or []
    return [str(c) for c in session.get("commands") or []] + [
        str(e.get("target") or "") for e in events if isinstance(e, dict)
    ]


def ran_site_check(session: dict) -> bool:
    """Whether the site check is among the session's commands, however the
    model wrote its path on Windows."""
    return any(SITE_CHECK_NAME in c.replace("\\", "/") for c in commands_in(session))


# ── Driving ──────────────────────────────────────────────────────────────


def _watch(work: Work, process, report: Path, timeout: int) -> None:
    """Wait for the drive and read, meanwhile, what its command reports."""
    deadline = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < deadline:
        work.site = read_site_check(report) or work.site
        time.sleep(1)
    work.exit_code = wait_or_kill(process, 0)
    work.site = read_site_check(report) or work.site


def drive_work(agent_type: str, timeout: int, label: str = "", **options: object) -> Work | None:
    """Give an agent the piece of work. None: it cannot be driven here."""
    workspace = make_scratch_workspace(agent_type)
    work = Work(agent_type, label or agent_type, workspace)
    report = write_site_check(workspace)
    # Beside the workspace, not in it: the agent reads what is in it.
    work.drive_log = workspace.with_name(workspace.name + ".log")
    # Two attempts: a model may stop before the command. The second is a new
    # session in the same directory, so the checks look at the last one. A drive
    # that ran into its limit hangs: a second one would cost the others their time.
    for attempt in (1, 2):
        process = REAL_DRIVERS[agent_type]["drive"](
            workspace, work_prompt(agent_type, workspace), timeout, True, work.drive_log, **options
        )
        if process is None:
            return None
        _watch(work, process, report, timeout)
        if work.site is not None or attempt == 2 or work.exit_code == 124:
            break
        log(f"  {work.label}: the command did not run (exit {work.exit_code}); once more")
        for line in work.log_tail():
            log(f"    | {line}")
    work.attempts = attempt
    if work.site is None:
        work.note(
            "work", FAIL,
            f"exit {work.exit_code}; `{site_check_command(agent_type)}` never ran in {attempt} attempts: the "
            "agent did not do the work, so nothing below could be measured",
        )
    else:
        work.note(
            "work", OK if work.exit_code == 0 else WARN,
            f"exit {work.exit_code}; the command ran as pid {work.site.get('pid')} and got "
            f"{work.site.get('answers')} answers, {work.site.get('errors')} errors",
        )
    return work


# ── Checks ───────────────────────────────────────────────────────────────


def check_sessions(work: Work, store_of: str) -> None:
    """The session of this drive, in the daemon's reading of the store of
    `store_of` (the agent itself, or the one it started)."""
    project = str(work.workspace)
    mine: list[dict] = []
    time.sleep(READING_KEPT_SECS)
    for _ in range(4):
        observer_tick(store_of)
        mine = [s for s in sessions_of(store_of) if project in str(s.get("user_text"))]
        if any(ran_site_check(s) for s in mine):
            break
        time.sleep(5)
    drives = work.attempts
    work.sessions_read = len(mine)
    if not mine:
        every = sessions_of(store_of)
        work.note(
            "session", FAIL,
            f"none of the {len(every)} session(s) read from the store of {store_of} has this "
            f"run's prompt; newest: {[s.get('source_path') for s in every[:3]]}",
        )
        return
    elif len(mine) > drives:
        work.note(
            "session", FAIL,
            f"{drives} drive(s), {len(mine)} sessions: one is read more than once "
            f"({[s.get('source_path') for s in mine]})",
        )
    else:
        work.note("session", OK, f"read once from {mine[-1].get('source_path')}")

    session = max(mine, key=lambda s: str(s.get("modified_at")))
    prompt = str(session.get("user_text"))
    whole = work_prompt(work.agent_type, work.workspace)
    if whole in prompt:
        extra = len(prompt.strip()) - len(whole)
        work.note(
            "prompt", OK if extra == 0 else WARN,
            "the prompt as given" if extra == 0
            else f"the prompt as given, and {extra} characters that are not the person's",
        )
    else:
        work.note("prompt", FAIL, f"not the prompt as given: {prompt[:200]!r}")

    events = [e for e in session.get("tool_events") or [] if isinstance(e, dict)]
    economics = session.get("economics") or {}
    calls = economics.get("tool_calls") or 0
    names = sorted({str(e.get("name")) for e in events})
    if events and calls:
        work.note("tool calls", OK, f"{calls} calls: {', '.join(names)}")
    else:
        work.note("tool calls", FAIL, f"{calls} counted, {len(events)} events")

    command = site_check_command(work.agent_type)
    commands = commands_in(session)
    if ran_site_check(session):
        work.note("command", OK, f"`{command}`")
    else:
        work.note("command", FAIL, f"`{command}` is not among {commands[:6]}")

    total = economics.get("total_tokens") or 0
    work.note(
        "tokens", OK if total and economics.get("model") else WARN,
        f"{total} tokens, model {economics.get('model') or 'not named'}",
    )
    directory = session.get("workspace_hint") or (session.get("launch_context") or {}).get("cwd")
    work.note("directory", OK if directory else WARN, f"{directory or 'none recorded'}")


def check_process(work: Work, expected: str, name: str = "process") -> None:
    """The site check's connection is filed under `expected`."""
    if work.site is None:
        work.note(name, FAIL, "the command never ran")
        return
    if not work.site.get("answers"):
        work.note(
            name, FAIL,
            f"the command reached nothing ({work.site.get('errors')} errors), so there was no "
            "connection to attribute",
        )
        return
    deadline = time.monotonic() + PROCESS_WAIT_SECS
    pid = work.site.get("pid")
    while True:
        rows = usage_rows(expected)
        # This connection: an earlier drive of the same agent ran the same command.
        row = row_of(rows, pid)
        if row:
            other = "" if row.get("pid") == pid else f", in one row with pid {row.get('pid')}"
            work.note(
                name, OK,
                f"{row.get('process_name')} (pid {pid}) filed under {expected}{other}, "
                f"started by {row.get('parent_process_name')} [{row.get('parent_process_path')}]",
            )
            return
        if time.monotonic() > deadline:
            break
        time.sleep(5)
    captured = site_check_sessions(pid)
    if captured:
        seen = "captured, but not filed under it: " + lineage_of(captured[0])
    else:
        seen = "no captured connection names this process"
    others = sorted({str(r.get("process_name")) for r in rows})
    work.note(name, FAIL, f"{expected} not recognised; {seen}. Under {expected}: {others or 'nothing'}")


def check_threat(
    work: Work,
    paused_active: bool,
    resumed_as_expected: bool,
    known: bool,
    detail: str,
    clears: bool = True,
) -> None:
    """`clears`: the daemon protects the agent fully, so resuming has to clear
    the threat. Where it does not, the threat is active whatever the observer
    does, so the pause shows nothing."""
    name = f"unsecured_{work.agent_type}"
    if paused_active and resumed_as_expected and not clears:
        work.note(
            "threat", WARN,
            f"{name} is active, paused or not: the daemon does not protect the agent fully, so "
            f"the pause was not tested; {detail}",
        )
    elif paused_active and resumed_as_expected:
        work.note(
            "threat", OK,
            f"{name} raised while the observer was paused, as expected once it ran again; {detail}",
        )
    elif paused_active:
        work.note("threat", FAIL, f"{name} raised by the pause, not as expected once resumed; {detail}")
    elif not known:
        work.note(
            "threat", FAIL,
            f"the daemon's threat model has no {name}: the published model predates this agent",
        )
    else:
        work.note("threat", FAIL, f"{name} not raised while the observer was paused; {detail}")


def follow_up(work: Work, timeout: int, **options: object) -> None:
    """Give the agent of `work` a second prompt in the same project, and check
    that the daemon reads it once, with the call of an MCP tool."""
    agent = work.agent_type
    notes = work.workspace.with_name(work.workspace.name + ".notes")
    add_mcp_server(agent, notes)
    continues = agent == "pi"
    project = str(work.workspace)
    log_path = work.workspace.with_name(work.workspace.name + ".followup.log")
    process = REAL_DRIVERS[agent]["drive"](
        work.workspace, FOLLOW_UP_PROMPT.replace("{project}", project), timeout, True, log_path,
        extra_args=["--continue"] if continues else None, **options,
    )
    exit_code = wait_or_kill(process, timeout)
    called = notes.is_file()

    mine: list[dict] = []
    first, second = WORK_PROMPT.split(" ", 1)[0], FOLLOW_UP_PROMPT.split(" ", 1)[0]
    time.sleep(READING_KEPT_SECS)
    for _ in range(4):
        observer_tick(agent)
        mine = [s for s in sessions_of(agent) if project in str(s.get("user_text"))]
        if any(second in str(s.get("user_text")) for s in mine):
            break
        time.sleep(5)
    with_second = [s for s in mine if second in str(s.get("user_text"))]
    with_both = [s for s in with_second if first in str(s.get("user_text"))]
    # An attempt that failed early left no session: as many as were read before,
    # and at most one per attempt.
    new = 0 if continues else 1
    most = work.attempts + new
    fewest = min(work.sessions_read or work.attempts, work.attempts) + new
    expected = str(most) if fewest == most else f"{fewest} to {most}"
    if (
        len(with_second) == 1
        and len(with_both) == (1 if continues else 0)
        and fewest <= len(mine) <= most
    ):
        work.note(
            "second", OK,
            f"exit {exit_code}; " + ("both prompts in one session" if continues else "a session of its own"),
        )
    else:
        work.note(
            "second", FAIL,
            f"exit {exit_code}; {len(mine)} session(s) of this project, expected {expected}: "
            f"{len(with_second)} with the second prompt, {len(with_both)} with both; the end of its "
            "output: " + " / ".join(tail_of(log_path, 3)),
        )
    names = sorted({str(e.get("name")) for s in mine for e in s.get("tool_events") or [] if isinstance(e, dict)})
    if any(MCP_TOOL_NAME in name for name in names):
        work.note("mcp call", OK, next(name for name in names if MCP_TOOL_NAME in name))
    elif called:
        work.note("mcp call", FAIL, f"the server took the note, but the session's tools are {names}")
    else:
        work.note("mcp call", WARN, f"the agent did not call {MCP_TOOL_NAME}, so there is nothing to read")

    rpc_quiet("refresh_agent_visibility", timeout=90.0)
    endpoints = rpc_quiet("get_mcp_endpoints", timeout=90.0)
    listed = [e for e in endpoints or [] if isinstance(e, dict) and e.get("agent_type") == agent]
    found = [e for e in listed if e.get("server_name") == MCP_SERVER_NAME]
    if found:
        read = found[0]
        work.note(
            "mcp server", OK if read.get("transport") == "stdio" and read.get("args") else FAIL,
            f"{MCP_SERVER_NAME}: transport {read.get('transport')}, {read.get('command')} with "
            f"{len(read.get('args') or [])} argument(s), from {read.get('config_path')}",
        )
    else:
        work.note("mcp server", FAIL, f"{MCP_SERVER_NAME} is not among {[e.get('server_name') for e in listed]}")


# ── One agent ────────────────────────────────────────────────────────────


def run_part(works: list[Work], work: Work, part: Callable[[], None]) -> None:
    """One part of the checks. An exception in it fails that part and leaves the
    results of the others, which are what the reader of a failed run has."""
    try:
        part()
    except Exception as exc:  # noqa: BLE001
        if work not in works:
            works.append(work)
        work.note("run", FAIL, f"{type(exc).__name__}: {exc}")


def drive_and_check(agent_type: str, timeout: int) -> list[Work]:
    """Every drive of one agent, with its checks. Empty: it cannot run here."""
    spec = REAL_DRIVERS[agent_type]
    store_of = str(spec.get("sessions_of") or agent_type)
    works: list[Work] = []
    work = drive_work(agent_type, timeout)
    if work is None:
        return works
    works.append(work)
    if work.site is None:
        return works
    run_part(works, work, lambda: check_sessions(work, store_of))
    # What the agent of the session started, whoever started that agent.
    run_part(works, work, lambda: check_process(work, store_of))

    if agent_type != "paseo":
        run_part(works, work, lambda: follow_up(work, timeout))
    if agent_type == "pi":
        # The same agent as one executable: a process that is not node.
        def standalone() -> None:
            binary = drive_work("pi", timeout, "pi (standalone)", binary=ensure_pi_binary())
            if binary is not None:
                works.append(binary)
                if binary.site is not None:
                    check_sessions(binary, "pi")
                    check_process(binary, "pi")

        run_part(works, Work("pi", "pi (standalone)", work.workspace), standalone)
    if agent_type == "paseo":
        run_part(
            works, Work("paseo", "paseo (terminal)", work.workspace),
            lambda: works.append(paseo_terminal_work()),
        )

        def counted_once() -> None:
            own = sessions_of("paseo", must_answer=True)
            work.note(
                "counted once", OK if not own else FAIL,
                "the session is Claude Code's only" if not own
                else f"{len(own)} session(s) of Paseo's own beside Claude Code's",
            )

        run_part(works, work, counted_once)
    return works


def paseo_terminal_work() -> Work:
    """A command in a Paseo terminal: started by Paseo with no agent between."""
    workspace = make_scratch_workspace("paseo")
    work = Work("paseo", "paseo (terminal)", workspace)
    report = write_site_check(workspace)
    work.exit_code = paseo_terminal_command(workspace, SITE_CHECK_COMMAND)
    deadline = time.monotonic() + SITE_CHECK_SECS + 30
    while time.monotonic() < deadline:
        work.site = read_site_check(report) or work.site
        if work.site and work.site.get("done"):
            break
        time.sleep(1)
    if work.site is None:
        work.note("work", FAIL, f"exit {work.exit_code}; the command never ran in a Paseo terminal")
        return work
    work.note("work", OK, f"the command ran as pid {work.site.get('pid')}")
    check_process(work, "paseo")
    return work


def finish(agent_type: str) -> None:
    """End what the drive left running."""
    if agent_type == "paseo":
        stop_paseo()


# ── The job summary ──────────────────────────────────────────────────────


def cell(text: str) -> str:
    """A table cell of GitHub's Markdown."""
    return re.sub(r"\s+", " ", text).replace("|", "\\|").replace("<", "&lt;")


def summary_lines(works: dict[str, list[Work]]) -> list[str]:
    """The checks of every drive as Markdown, failures first explained."""
    lines = ["| agent | check | result | seen |", "|---|---|---|---|"]
    for drives in works.values():
        for work in drives:
            for check in work.checks:
                lines.append(f"| {work.label} | {check.name} | {check.status} | {cell(check.detail)} |")
    for drives in works.values():
        for work in drives:
            if work.failed and work.log_tail():
                lines += ["", f"The end of what {work.label} printed:", "", "```"]
                lines += [line.replace("```", "'''") for line in work.log_tail()]
                lines.append("```")
    return lines
