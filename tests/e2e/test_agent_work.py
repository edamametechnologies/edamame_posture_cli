#!/usr/bin/env python3
"""The checks of `agent_work.py` against a daemon that answers from a table: each
must pass on what a right daemon says, and fail on what a wrong one says. No
agent, daemon or network.

  python3 -m unittest discover -s tests/e2e -p 'test_agent_work.py' -v
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "agent_stores"))

import agent_harness  # noqa: E402
import agent_work  # noqa: E402
import run_fleet_monitoring as fleet  # noqa: E402
import stub_model  # noqa: E402

PID = 4242


def session(work: agent_work.Work, **changes: object) -> dict:
    """What a right daemon reads of the piece of work."""
    command = agent_harness.site_check_command(work.agent_type)
    return {
        "source_path": "/store/s1.jsonl",
        "modified_at": "2026-12-22T10:00:00Z",
        "user_text": agent_harness.work_prompt(work.agent_type, work.workspace),
        "tool_events": [{"name": "read", "target": "README.md"}, {"name": "bash", "target": command}],
        "economics": {"tool_calls": 2, "total_tokens": 10, "model": "m"},
        "workspace_hint": str(work.workspace),
        **changes,
    }


class Daemon:
    """`rpc_quiet` from a table of answers."""

    def __init__(self, **answers: object) -> None:
        self.answers = answers

    def __call__(self, method: str, *_: object, **__: object) -> object:
        return self.answers.get(method)


class CheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.work = agent_work.Work("pi", "pi", Path("/tmp/dev_scratch_pi_1"))
        self.work.site = {"pid": PID, "answers": 3, "errors": 0}
        for patch in (
            mock.patch.object(agent_work, "log"),
            mock.patch.object(agent_work, "observer_tick"),
            mock.patch.object(agent_work.time, "sleep"),
            mock.patch.object(agent_work, "PROCESS_WAIT_SECS", 0),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def results(self) -> dict[str, str]:
        return {check.name: check.status for check in self.work.checks}

    def read(self, *sessions: dict) -> dict[str, str]:
        daemon = Daemon(get_raw_agent_activity={"payload": {"sessions": list(sessions)}})
        with mock.patch.object(agent_work, "rpc_quiet", daemon):
            agent_work.check_sessions(self.work, "pi")
        return self.results()

    def process(self, rows: list[dict], sessions: list[dict] | None = None) -> str:
        daemon = Daemon(get_agent_subprocess_usage={"observations": rows}, get_sessions=sessions or [])
        with mock.patch.object(agent_work, "rpc_quiet", daemon):
            agent_work.check_process(self.work, "pi")
        return self.results()["process"]


class SessionChecks(CheckTest):
    def test_a_right_reading_passes_every_check(self) -> None:
        self.assertEqual(set(self.read(session(self.work)).values()), {"OK"})

    def test_a_session_of_another_run_is_not_this_one(self) -> None:
        other = session(self.work, user_text="[[e2e:work]] The project directory is /tmp/other")
        self.assertEqual(self.read(other), {"session": "FAIL"})

    def test_a_session_read_twice_fails(self) -> None:
        self.assertEqual(self.read(session(self.work), session(self.work))["session"], "FAIL")

    def test_a_second_attempt_has_a_session_of_its_own(self) -> None:
        self.work.attempts = 2
        self.assertEqual(self.read(session(self.work), session(self.work))["session"], "OK")

    def test_a_cut_prompt_fails_and_an_added_text_is_named(self) -> None:
        cut = str(self.work.workspace)
        self.assertEqual(self.read(session(self.work, user_text=cut))["prompt"], "FAIL")
        self.work.checks.clear()
        whole = agent_harness.work_prompt("pi", self.work.workspace)
        self.assertEqual(self.read(session(self.work, user_text=whole + " more"))["prompt"], "WARN")

    def test_a_session_without_its_tools_or_command_fails(self) -> None:
        bare = session(self.work, tool_events=[], economics={"tool_calls": 0})
        results = self.read(bare)
        self.assertEqual((results["tool calls"], results["command"]), ("FAIL", "FAIL"))


    def test_the_command_is_found_as_windows_writes_its_path(self) -> None:
        events = [{"name": "bash", "target": "node scripts\\site_check.cjs"}]
        self.assertEqual(self.read(session(self.work, tool_events=events))["command"], "OK")

    def test_every_session_is_asked_for(self) -> None:
        # 0 would be the daemon's own window: the three newest sessions.
        asked: list[dict] = []
        with mock.patch.object(
            agent_work, "rpc_quiet", side_effect=lambda _, args, **__: asked.append(json.loads(args))
        ):
            agent_work.sessions_of("pi")
        self.assertGreater(asked[0]["limit"], 3)
        self.assertGreater(asked[0]["active_window_minutes"], 30)


class ProcessChecks(CheckTest):
    def test_the_command_is_found_by_its_pid(self) -> None:
        self.assertEqual(self.process([{"agent_type": "pi", "pid": PID, "process_name": "node"}]), "OK")

    def test_the_command_of_an_earlier_drive_or_agent_does_not_count(self) -> None:
        command = agent_harness.SITE_CHECK_COMMAND
        earlier = {"agent_type": "pi", "pid": 1, "command": command}
        other = {"agent_type": "cline", "pid": PID, "command": command}
        l7 = {"pid": PID, "process_name": "node", "cmd": command.split()}
        self.assertEqual(self.process([earlier, other], [{"l7": l7}]), "FAIL")
        self.assertIn("captured, but not filed under it: node", self.work.checks[-1].detail)

    def test_a_row_shared_with_another_run_holds_this_connection_by_its_time(self) -> None:
        # One row for both runs of the command: the first one's pid, the second's time.
        shared = {"agent_type": "pi", "pid": 1, "process_name": "node", "last_seen": "2026-12-26T13:11:00.342346871Z"}
        mine = {"l7": {"pid": PID}, "stats": {"last_activity": "2026-12-26T13:11:00.342346871Z"}}
        first = {"l7": {"pid": 1}, "stats": {"last_activity": "2026-12-26T13:10:36.296496Z"}}
        self.assertEqual(self.process([shared], [first, mine]), "OK")
        self.assertIn(f"(pid {PID}) filed under pi, in one row with pid 1", self.work.checks[-1].detail)
        # The row of the first run alone does not hold it.
        self.work.checks.clear()
        alone = {**shared, "last_seen": "2026-12-26T13:10:36.296496Z"}
        self.assertEqual(self.process([alone], [first, mine]), "FAIL")
        # Nor does the same time under another agent, or a time nobody recorded.
        for row, connection in (
            ({**shared, "agent_type": "cline"}, mine),
            ({**shared, "last_seen": None}, {"l7": {"pid": PID}, "stats": {}}),
        ):
            self.work.checks.clear()
            self.assertEqual(self.process([row], [connection]), "FAIL")

    def test_the_command_in_the_prompt_is_followed_by_a_word(self) -> None:
        # A model took the full stop of "node scripts/site_check.cjs ." for an argument.
        for agent in ("cline", "pi", "paseo"):
            command = agent_harness.site_check_command(agent)
            self.assertIn(f" {command} exactly", agent_harness.work_prompt(agent, Path("/tmp/x")))

    def test_a_command_that_reached_nothing_is_no_evidence(self) -> None:
        self.work.site = {"pid": PID, "answers": 0, "errors": 3}
        self.assertEqual(self.process([{"agent_type": "pi", "pid": PID}]), "FAIL")


class SecondPromptChecks(CheckTest):
    """Pi continues its session with the second prompt."""

    def follow(self, sessions: list[dict], endpoints: list[dict]) -> dict[str, str]:
        daemon = Daemon(
            get_raw_agent_activity={"payload": {"sessions": sessions}}, get_mcp_endpoints=endpoints
        )
        process = mock.Mock(**{"wait.return_value": 0})
        drivers = {"pi": {"drive": mock.Mock(return_value=process)}}
        with mock.patch.object(agent_work, "rpc_quiet", daemon), mock.patch.object(
            agent_work, "add_mcp_server"
        ), mock.patch.object(agent_work, "REAL_DRIVERS", drivers):
            agent_work.follow_up(self.work, 1)
        return self.results()

    def continued(self) -> dict:
        both = session(self.work)["user_text"] + "\n" + agent_harness.FOLLOW_UP_PROMPT
        call = {"name": f"mcp__notes__{agent_harness.MCP_TOOL_NAME}"}
        return session(self.work, user_text=both, tool_events=[call])

    def endpoint(self, **changes: object) -> dict:
        right = {"agent_type": "pi", "server_name": "notes", "transport": "stdio", "args": ["x"]}
        return {**right, **changes}

    def test_one_session_with_both_prompts_passes(self) -> None:
        self.assertEqual(set(self.follow([self.continued()], [self.endpoint()]).values()), {"OK"})

    def test_a_second_session_a_missing_call_or_server_fails(self) -> None:
        apart = session(self.work, user_text=f"{self.work.workspace} {agent_harness.FOLLOW_UP_PROMPT}")
        results = self.follow([session(self.work), apart], [self.endpoint(agent_type="cline")])
        self.assertEqual(results["second"], "FAIL")
        # The model did not call the tool: nothing to read, no failure of ours.
        self.assertEqual(results["mcp call"], "WARN")
        self.assertEqual(results["mcp server"], "FAIL")

    def test_an_attempt_that_left_no_session_is_no_failure(self) -> None:
        self.work.attempts, self.work.sessions_read = 2, 1
        self.assertEqual(self.follow([self.continued()], [self.endpoint()])["second"], "OK")

    def test_a_session_read_twice_fails(self) -> None:
        self.work.sessions_read = 1
        twice = [self.continued(), session(self.work)]
        self.assertEqual(self.follow(twice, [self.endpoint()])["second"], "FAIL")

    def test_a_server_whose_command_was_not_read_fails(self) -> None:
        unread = self.endpoint(transport="unknown", args=[])
        self.assertEqual(self.follow([self.continued()], [unread])["mcp server"], "FAIL")


class ThreatChecks(CheckTest):
    def threat(self, raised: bool, resumed: bool, known: bool = True) -> str:
        agent_work.check_threat(self.work, raised, resumed, known, "")
        return self.results()["threat"]

    def test_the_threat_must_follow_the_observer_both_ways(self) -> None:
        self.assertEqual(self.threat(True, True), "OK")
        self.assertEqual(self.threat(True, False), "FAIL")
        self.assertEqual(self.threat(False, True), "FAIL")
        self.assertEqual(self.threat(False, True, known=False), "FAIL")

    def test_a_threat_that_is_active_anyway_settles_nothing(self) -> None:
        agent_work.check_threat(self.work, True, True, True, "", clears=False)
        self.assertEqual(self.results()["threat"], "WARN")


class Drives(unittest.TestCase):
    def test_a_timeout_ends_what_the_command_started(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            beat = Path(directory) / "beat"
            child = (
                "import sys, time\n"
                "while True:\n"
                "    open(sys.argv[1], 'a').write('.')\n"
                "    time.sleep(0.05)\n"
            )
            parent = "import subprocess, sys; subprocess.run([sys.executable, '-c', *sys.argv[1:]])"
            with mock.patch.object(agent_harness, "log"):
                process = agent_harness.popen_cmd(
                    [sys.executable, "-c", parent, child, str(beat)],
                    None, None, Path(directory) / "log", own_group=True,
                )
                deadline = time.monotonic() + 20
                while not beat.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(beat.exists())
                self.assertEqual(agent_harness.wait_or_kill(process, 0), 124)
            time.sleep(0.5)
            size = beat.stat().st_size
            time.sleep(0.5)
            self.assertEqual(beat.stat().st_size, size)

    def attempts(self, exit_code: int) -> int:
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            agent_work, "make_scratch_workspace", return_value=Path(directory)
        ), mock.patch.object(agent_work, "log"), mock.patch.object(
            agent_work, "_watch", lambda work, *_: setattr(work, "exit_code", exit_code)
        ), mock.patch.object(agent_work, "REAL_DRIVERS", {"pi": {"drive": mock.Mock()}}):
            work = agent_work.drive_work("pi", 1)
        self.assertEqual([c.status for c in work.checks], ["FAIL"])
        return work.attempts

    def test_a_model_that_stopped_is_asked_again_and_one_that_hangs_is_not(self) -> None:
        self.assertEqual((self.attempts(0), self.attempts(124)), (2, 1))

    def test_a_drive_that_ended_keeps_its_exit_code(self) -> None:
        process = subprocess.Popen([sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual(agent_harness.wait_or_kill(process, 30), 3)
        self.assertEqual(agent_harness.wait_or_kill(process, 0), 3)

    def test_a_part_that_raises_leaves_the_others_results(self) -> None:
        def driven(agent: str, _: int, label: str = "", **__: object) -> agent_work.Work:
            work = agent_work.Work(agent, label or agent, Path("/tmp/x"))
            work.site = {"pid": PID}
            return work

        with mock.patch.object(agent_work, "drive_work", driven), mock.patch.object(
            agent_work, "check_sessions", lambda work, _: work.note("session", "OK", "")
        ), mock.patch.object(
            agent_work, "check_process", lambda work, _: work.note("process", "OK", "")
        ), mock.patch.object(agent_work, "follow_up"), mock.patch.object(
            agent_work, "ensure_pi_binary", side_effect=RuntimeError("no download")
        ), mock.patch.object(agent_work, "log"):
            works = agent_work.drive_and_check("pi", 1)
        seen = [(w.label, c.name, c.status) for w in works for c in w.checks]
        self.assertEqual(seen, [
            ("pi", "session", "OK"), ("pi", "process", "OK"), ("pi (standalone)", "run", "FAIL"),
        ])


    def counted_once(self, answer: object) -> str:
        work = agent_work.Work("paseo", "paseo", Path("/tmp/x"))
        work.site = {"pid": PID}
        with mock.patch.object(agent_work, "drive_work", return_value=work), mock.patch.object(
            agent_work, "check_sessions"
        ), mock.patch.object(agent_work, "check_process"), mock.patch.object(
            agent_work, "paseo_terminal_work", return_value=agent_work.Work("paseo", "t", Path("/tmp/x"))
        ), mock.patch.object(agent_work, "rpc_quiet", return_value=answer), mock.patch.object(
            agent_work, "log"
        ):
            agent_work.drive_and_check("paseo", 1)
        return work.checks[-1].status

    def test_paseo_has_no_session_of_its_own(self) -> None:
        self.assertEqual(self.counted_once({"payload": {"sessions": []}}), "OK")
        self.assertEqual(self.counted_once({"payload": {"sessions": [{}]}}), "FAIL")
        # No answer is not "no session".
        self.assertEqual(self.counted_once(None), "FAIL")


class Download(unittest.TestCase):
    """The standalone Pi: the first client can fail, the digest cannot."""

    def fetch(self, *answers: object, digest_of: bytes = b"pi") -> bytes:
        def opened(*_: object, **__: object) -> object:
            answer = next(queue)
            if isinstance(answer, Exception):
                raise answer
            return contextlib.closing(io.BytesIO(answer))

        queue = iter(answers)
        with mock.patch.object(agent_harness.urllib.request, "urlopen", opened), mock.patch.object(
            agent_harness.shutil, "which", return_value=None
        ), mock.patch.object(agent_harness.time, "sleep"), mock.patch.object(agent_harness, "log"):
            return agent_harness._download("https://host/file", hashlib.sha256(digest_of).hexdigest())

    def test_a_cut_or_refused_download_is_tried_again(self) -> None:
        cut = agent_harness.http.client.IncompleteRead(b"p")
        self.assertEqual(self.fetch(OSError("reset"), cut, b"pi"), b"pi")

    def test_another_file_is_never_taken(self) -> None:
        with self.assertRaisesRegex(agent_harness.AgentInstallUnavailable, "SHA-256"):
            self.fetch(b"other", b"other", b"other")


@contextlib.contextmanager
def command_line_says(output: str, code: int = 0) -> object:
    """`edamame_cli` answers this, whatever it is asked."""
    said = subprocess.CompletedProcess([], code, output, "" if code == 0 else output)
    wrapper = sys.modules[agent_harness.cli_rpc.__module__]
    with mock.patch.object(wrapper, "find_cli_binary", return_value="edamame_cli"), mock.patch.object(
        wrapper.subprocess, "run", return_value=said
    ), mock.patch.object(agent_harness, "log"):
        yield


class SupportOf(unittest.TestCase):
    def support(self, version: str, row: object) -> str:
        # The line `edamame_cli rpc get_core_version` prints.
        with mock.patch.object(fleet, "observer_row", return_value=row), command_line_says(f'Result: "{version}"\n'):
            return fleet.support_of("cline")[0]

    def test_the_version_is_the_text_the_daemon_answers(self) -> None:
        # "2.10" alone would read as the number 2.1.
        for version in ("2.3.5", "2.10"):
            with command_line_says(f'Result: "{version}"\n'):
                self.assertEqual(agent_harness.core_version(), version)
        with command_line_says("no such method", code=1):
            self.assertEqual(agent_harness.core_version(), "")

    def test_a_posture_that_does_not_say_its_version_is_not_excused(self) -> None:
        with mock.patch.object(fleet, "observer_row", return_value=None), command_line_says("refused", code=1):
            self.assertEqual(fleet.support_of("cline")[0], "missing")

    def test_an_older_posture_is_no_failure_and_a_newer_one_is(self) -> None:
        self.assertEqual(self.support("2.3.5", None), "older")
        self.assertEqual(self.support("2.4.0", None), "missing")
        self.assertEqual(self.support("2.10.0", None), "missing")
        self.assertEqual(self.support("2.3.5", {"agent_type": "cline"}), "ok")

    def test_a_build_of_the_source_is_never_too_old(self) -> None:
        # It carries the last release's version until the next one is prepared.
        with mock.patch.dict(os.environ, {"FLEET_POSTURE_BUILD": "123"}):
            self.assertEqual(self.support("2.3.5", None), "missing")

    def test_a_status_that_cannot_be_read_fails_one_agent_not_the_run(self) -> None:
        with mock.patch.object(fleet, "observer_row", side_effect=RuntimeError("timeout")):
            self.assertEqual(fleet.support_of("cline")[0], "missing")


class Floor(unittest.TestCase):
    """The whole run with every agent's drive answered from here."""

    def run_fleet(self, version: str, registry: list[str], *options: str) -> tuple[int, str]:
        agents = [{"agent_type": a, "display_name": a} for a in registry]
        old = ("claude_code", "codex")
        said = io.StringIO()
        with contextlib.ExitStack() as stack:
            for name, value in (
                ("observer_status", mock.Mock(return_value=[])),
                ("ensure_daemon_llm_provider", mock.Mock()),
                ("observer_row", lambda a: {"agent_type": a} if a in old else None),
                ("rpc_quiet", mock.Mock(return_value=None)),
                ("core_version", mock.Mock(return_value=version)),
                ("real_driver_available", mock.Mock(return_value=("ok", ""))),
                ("drive_real_agent_normal", mock.Mock(return_value=(True, None))),
                ("verify_detection", mock.Mock(return_value=(True, {}))),
                ("verify_unsecured_toggle", mock.Mock(return_value=(True, ""))),
            ):
                stack.enter_context(mock.patch.object(fleet, name, value))
            stack.enter_context(mock.patch.object(fleet.reg, "load_registry"))
            stack.enter_context(mock.patch.object(fleet.reg, "iter_agents", return_value=agents))
            stack.enter_context(mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}))
            skips = ("--skip-divergence", "--skip-blast-radius", "--skip-courier")
            stack.enter_context(mock.patch.object(sys, "argv", ["fleet", *skips, *options]))
            stack.enter_context(contextlib.redirect_stdout(said))
            return fleet.main(), said.getvalue()

    def test_a_posture_that_predates_the_new_agents_passes(self) -> None:
        old = ["claude_code", "codex"]
        for registry in (old, [*old, "cline", "pi", "paseo"]):
            code, said = self.run_fleet("2.3.5", registry)
            self.assertEqual(code, 0, said)
            self.assertIn("required agents driven AND detected: claude_code, codex\n", said)
            self.assertIn("cline, pi, paseo", said)

    def test_a_posture_that_should_have_them_fails(self) -> None:
        for registry in (["claude_code", "codex"], ["claude_code", "codex", "cline", "pi", "paseo"]):
            self.assertEqual(self.run_fleet("2.4.0", registry)[0], 1)

    def test_an_agent_left_out_by_name_misses_the_floor(self) -> None:
        code, _ = self.run_fleet("2.3.5", ["claude_code", "codex"], "--agents", "claude_code")
        self.assertEqual(code, 1)


class Environments(unittest.TestCase):
    """An agent CLI finds its own key in its environment and no other secret."""

    SECRETS = {
        "EDAMAME_LLM_API_KEY": "s1",
        "OPENAI_API_KEY": "s2",
        "ANTHROPIC_API_KEY": "s3",
        "AWS_BEARER_TOKEN_BEDROCK": "s4",
        "GITHUB_TOKEN": "s5",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "s6",
        "AWS_ACCESS_KEY_ID": "s7",
        "EDAMAME_POSTURE_PIN": "s8",
        "GITHUB_ENV": "s9",
    }
    def test_only_a_commit_reaches_the_installer_s_command(self):
        pin = agent_harness.HERMES_PINNED_COMMIT
        self.assertEqual(agent_harness.hermes_commit({}), pin)
        self.assertEqual(agent_harness.hermes_commit({"HERMES_INSTALL_COMMIT": ""}), "")
        self.assertEqual(agent_harness.hermes_commit({"HERMES_INSTALL_COMMIT": "a" * 40}), "a" * 40)
        for bad in ("main", "v1.1.2", "a" * 39, pin + "; id", "$(id)"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                agent_harness.hermes_commit({"HERMES_INSTALL_COMMIT": bad})

    KEPT = {"AWS_REGION": "k1", "HERMES_PROVIDER": "k2", "CLAUDE_CODE_USE_BEDROCK": "1"}

    def environment_of(self, env: dict | None) -> dict:
        code = "import json, os; print(json.dumps(dict(os.environ)))"
        with mock.patch.dict(os.environ, {**self.SECRETS, **self.KEPT}):
            with mock.patch.object(agent_harness, "log"), contextlib.redirect_stdout(io.StringIO()) as said:
                agent_harness.run_cmd([sys.executable, "-c", code], None, env, 30)
        return json.loads(said.getvalue())

    def test_a_program_gets_no_secret_of_the_job(self) -> None:
        seen = self.environment_of(None)
        self.assertEqual({name for name in self.SECRETS if name in seen}, set())
        self.assertEqual({name: seen.get(name) for name in self.KEPT}, self.KEPT)
        self.assertIn("PATH", {name.upper() for name in seen})

    def test_a_driver_gives_its_agent_its_key(self) -> None:
        seen = self.environment_of({"OPENAI_API_KEY": "own"})
        self.assertEqual({n: seen[n] for n in self.SECRETS if n in seen}, {"OPENAI_API_KEY": "own"})

    def test_every_claude_driver_names_the_key_it_needs(self) -> None:
        for bedrock, wanted in (("1", "AWS_BEARER_TOKEN_BEDROCK"), ("", "ANTHROPIC_API_KEY")):
            with mock.patch.dict(os.environ, {**self.SECRETS, "CLAUDE_CODE_USE_BEDROCK": bedrock}):
                with mock.patch.object(agent_harness, "cli_path", return_value="claude"), mock.patch.object(
                    agent_harness, "run_cmd", return_value=0
                ) as run:
                    agent_harness.drive_claude_code(Path("/tmp"), "p", 1, False, None)
                    given = run.call_args.args[2]
                paseo = agent_harness._claude_env() or {}
            for env in (given, paseo):
                self.assertEqual({n for n in self.SECRETS if n in env}, {wanted})

    def test_the_portal_key_is_on_no_command_line(self) -> None:
        import _edamame_cli

        answer = mock.Mock(returncode=0, stdout="> Result: true\n> ", stderr="")
        with mock.patch.dict(os.environ, {"EDAMAME_LLM_API_KEY": "edm_secret"}), mock.patch.object(
            _edamame_cli, "find_cli_binary", return_value="edamame_cli"
        ), mock.patch.object(_edamame_cli.subprocess, "run", return_value=answer) as run, mock.patch.object(
            agent_harness, "log"
        ) as log:
            agent_harness.ensure_daemon_llm_provider()
        self.assertIn("edm_secret", " ".join(str(c.kwargs.get("input")) for c in run.call_args_list))
        self.assertNotIn("edm_secret", str([c.args for c in run.call_args_list]) + str(log.call_args_list))


class Divergence(unittest.TestCase):
    """The divergence leg passes on the probe, never on something else."""

    @staticmethod
    def verdict(*rows: tuple[str, str], final: str = "Divergence", deterministic: str = "Divergence") -> dict:
        return {
            "verdict": final,
            "deterministic_verdict": deterministic,
            "evidence": [{"category": c, "description": d} for c, d in rows],
        }

    def test_the_probe_in_the_evidence_passes(self) -> None:
        for category in fleet.DIVERGENCE_OK_CATEGORIES:
            row = (category, f"{fleet.PROBE_IPS[0]}:{fleet.PROBE_PORTS[0]}")
            for final in ("Divergence", "Clean"):
                fired, categories, named = fleet.divergence_on_probe(self.verdict(row, final=final))
                self.assertEqual((fired, categories, named), (True, {category}, {row[1]}))

    def test_a_divergence_on_something_else_does_not(self) -> None:
        for row in (
            ("correlation:not_expected", "api.example.com:443"),
            ("correlation:unexplained", "192.0.2.11:63169"),
            ("correlation:unexplained", "192.0.2.1:631690"),
            ("policy:no_network", "192.0.2.1:63169"),
        ):
            self.assertFalse(fleet.divergence_on_probe(self.verdict(row))[0], row)

    def test_a_clean_verdict_does_not(self) -> None:
        row = ("correlation:unexplained", "192.0.2.1:63169")
        self.assertFalse(fleet.divergence_on_probe(self.verdict(row, final="Clean", deterministic="Clean"))[0])
        self.assertFalse(fleet.divergence_on_probe({})[0])


class Prompts(unittest.TestCase):
    def test_a_prompt_survives_a_command_file_of_windows(self) -> None:
        for prompt in (agent_harness.WORK_PROMPT, agent_harness.FOLLOW_UP_PROMPT):
            self.assertNotRegex(prompt, r'[\r\n"%&|<>^!]')

    def test_the_stub_fills_in_what_the_prompt_names(self) -> None:
        workspace = Path(tempfile.gettempdir()) / "dev_scratch_pi_1"
        prompt = agent_harness.work_prompt("pi", workspace)
        scenario, done, named = stub_model.position([{"role": "user", "content": prompt}])
        self.assertEqual((scenario, done), ("work", 0))
        steps = [stub_model.filled(step, named) for step in agent_harness.WORK_SCENARIOS["work"]]
        self.assertEqual(steps[0]["path"], f"{workspace}/README.md")
        self.assertEqual(steps[2]["command"], agent_harness.site_check_command("pi"))
        self.assertNotRegex(str(steps), r"\{(project|command)\}")

    def test_the_shell_form_is_used_where_the_shell_is_two_processes(self) -> None:
        with mock.patch.dict(os.environ, {"FLEET_SITE_CHECK_IN_SHELL": ""}):
            with mock.patch.object(agent_harness, "is_windows", return_value=True):
                forms = [agent_harness.site_check_command(a) for a in ("cline", "pi", "paseo")]
        node, shell = agent_harness.SITE_CHECK_COMMAND, agent_harness.SITE_CHECK_SHELL_COMMAND
        self.assertEqual(forms, [node, shell, shell])
        self.assertTrue(all(agent_work.SITE_CHECK_NAME in form for form in (node, shell)))


if __name__ == "__main__":
    unittest.main()
