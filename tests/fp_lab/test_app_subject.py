#!/usr/bin/env python3
"""Tests for the FP lab's second subject, the application with its helper
(app_subject.py), and for what the runner refuses before it drives an agent.
Nothing here downloads, installs, starts or calls anything.

    python3 -m unittest discover -s tests/fp_lab -p 'test_*.py'
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import app_subject as app  # noqa: E402
import run_fp_lab as lab  # noqa: E402

HOSTED = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
MODES_OFF = {"policy_mode": "off", "attack_mode": "off", "policy_effective": "off", "attack_effective": "off",
             "state": "inactive"}
IN_SYNC = {"active": True, "capture_in_sync": True, "file_monitor_in_sync": True}


class Machine(unittest.TestCase):
    def test_only_a_hosted_runner_is_a_throwaway_machine(self):
        self.assertTrue(app.throwaway_machine(HOSTED))
        for env in ({}, {"GITHUB_ACTIONS": "true"}, {"RUNNER_ENVIRONMENT": "github-hosted"},
                    dict(HOSTED, RUNNER_ENVIRONMENT="self-hosted")):
            self.assertFalse(app.throwaway_machine(env), env)

    def test_up_and_down_do_nothing_elsewhere(self):
        never = mock.Mock(side_effect=AssertionError("something was done on this machine"))
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "", "RUNNER_ENVIRONMENT": ""}), \
                mock.patch.multiple(app, fetch=never, verify=never, install=never, start=never, rpc=never, listening=never), \
                mock.patch.object(app.os, "kill", never), mock.patch.object(app.platform, "system", return_value="Darwin"), \
                tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            (Path(folder) / "app.pid").write_text("1")
            self.assertEqual(app.up("2.4.1", Path(folder)), 2)
            self.assertEqual(app.down(Path(folder)), 2)

    def test_a_port_that_is_held_stops_it_before_the_download(self):
        never = mock.Mock(side_effect=AssertionError("the download started"))
        with mock.patch.dict(os.environ, HOSTED), mock.patch.object(app.platform, "system", return_value="Windows"), \
                mock.patch.multiple(app, fetch=never, listening=lambda port: port == app.RPC_PORT), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(app.up("2.4.1", Path("unused")), 2)
        self.assertIn(str(app.RPC_PORT), said.getvalue())

    def test_up_says_what_the_application_lacks(self):
        answers = {"get_core_version": "2.4.1+7", "agentic_set_protection": {"success": True},
                   "get_helper_state": "Enabled", "get_helper_sync_status": IN_SYNC}
        for change, code, words in (({}, 0, "stands behind"), ({"get_core_version": "2.4.0+1"}, 2, "not 2.4.1"),
                                    ({"agentic_set_protection": {"success": False}}, 2, "protection was not turned on"),
                                    ({"get_helper_state": "Disabled"}, 2, "the helper is Disabled")):
            table = {**answers, **change}
            nothing = mock.Mock()
            with mock.patch.dict(os.environ, HOSTED), mock.patch.object(app.platform, "system", return_value="Darwin"), \
                    mock.patch.multiple(app, fetch=nothing, verify=nothing, install=nothing, start=nothing, listening=lambda port: False,
                                        rpc=lambda method, args=None, plain=False: table[method],
                                        wait_for=lambda what, limit, step=0: what()), \
                    contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(app.up("2.4.1", Path("unused")), code, change)
            self.assertIn(words, said.getvalue())


class Package(unittest.TestCase):
    def test_the_url_takes_a_version_and_a_system_with_a_helper(self):
        self.assertTrue(app.package_url("Darwin", "2.4.1").endswith("/macos/edamame-2.4.1.pkg"))
        self.assertTrue(app.package_url("Windows", "2.4.1").endswith("/windows/edamame-2.4.1-setup.exe"))
        for system, version in (("Linux", "2.4.1"), ("Darwin", "latest"), ("Darwin", "2.4.1/../x"), ("Darwin", "")):
            with self.assertRaises(ValueError):
                app.package_url(system, version)

    def test_the_signer(self):
        mac = ("Package \"edamame.pkg\":\n   Status: signed by a developer certificate issued by Apple for distribution\n"
               "   Certificate Chain:\n    1. {}\n       Expires: 2027\n")
        self.assertTrue(app.signed_by_us("Darwin", mac.format(app.MAC_SIGNER)))
        self.assertFalse(app.signed_by_us("Darwin", mac.format("Developer ID Installer: Somebody Else (ABCDE12345)")))
        self.assertFalse(app.signed_by_us("Darwin", "Package \"edamame.pkg\":\n   Status: no signature\n"))
        ours = "CN=EDAMAME TECHNOLOGIES SAS, O=EDAMAME TECHNOLOGIES SAS, L=X, C=FR"
        self.assertTrue(app.signed_by_us("Windows", f"Valid|{ours}\r\n"))
        self.assertFalse(app.signed_by_us("Windows", f"HashMismatch|{ours}"))
        self.assertFalse(app.signed_by_us("Windows", "Valid|CN=x, O=EDAMAME TECHNOLOGIES SAS LOOKALIKE, C=FR"))
        self.assertFalse(app.signed_by_us("Windows", "NotSigned|"))

    def test_a_package_that_is_not_the_published_one_is_refused(self):
        def store(digest: str):
            return lambda url, timeout: io.BytesIO(f"{digest}  x\n".encode() if url.endswith(".sha256") else b"package")
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            right = hashlib.sha256(b"package").hexdigest()
            with mock.patch.object(app.urllib.request, "urlopen", store(right)):
                self.assertEqual(app.fetch("https://x/edamame-1.2.3.pkg", Path(folder)).read_bytes(), b"package")
            with mock.patch.object(app.urllib.request, "urlopen", store("0" * 64)), self.assertRaises(RuntimeError):
                app.fetch("https://x/edamame-1.2.3.pkg", Path(folder))


class Answers(unittest.TestCase):
    def test_the_kill_switch_may_be_off_or_warn(self):
        self.assertIsNone(app.kill_switch_problem(MODES_OFF, True))
        self.assertIsNone(app.kill_switch_problem(dict(MODES_OFF, policy_mode="warn", policy_effective="warn"), True))
        for field in ("policy_mode", "attack_mode", "policy_effective", "attack_effective"):
            for mode in ("enforce", "quarantine", None):
                self.assertIn(field, app.kill_switch_problem(dict(MODES_OFF, **{field: mode}), True) or "", mode)

    def test_an_unread_kill_switch_stops_the_application_alone(self):
        for status in (None, {}, "Method not found"):
            self.assertIsNotNone(app.kill_switch_problem(status, True))
            self.assertIsNone(app.kill_switch_problem(status, False))

    def test_the_helper_has_to_be_there_and_in_step(self):
        for state in ("Enabled", "EnabledFullDisk"):
            self.assertIsNone(app.helper_problem(state, IN_SYNC))
        for state in ("Disabled", "EnabledOutdated", "Fatal", "Unsupported", "", None):
            self.assertIsNotNone(app.helper_problem(state, IN_SYNC), state)
        self.assertIsNotNone(app.helper_problem("Enabled", None))
        self.assertIn("capture_in_sync", app.helper_problem("Enabled", dict(IN_SYNC, capture_in_sync=False)))
        # Not compared yet is not out of step: nothing was asked for.
        self.assertIsNone(app.helper_problem("Enabled", dict(IN_SYNC, capture_in_sync=None)))

    def test_what_the_machine_did_not_measure(self):
        rows = [{"sensor": "capture", "state": "running", "detail": ""},
                {"sensor": "file_events", "state": "degraded", "detail": "no writer"},
                {"sensor": "process_feed", "state": "unmeasured", "detail": ""}]
        self.assertEqual(app.not_measured({"sensors": rows}), ["file_events: degraded (no writer)", "process_feed: unmeasured"])
        self.assertEqual(app.not_measured({"sensors": rows[:1]}), [])
        self.assertEqual(len(app.not_measured(None)), 1)


class Preflight(unittest.TestCase):
    """What the runner refuses, with a daemon that answers from a table."""

    def preflight(self, answers: dict, subject: str = "app", leg: str = "llm", env: dict | None = None):
        table = {"get_connection": {"is_connected": False}, "agentic_get_kill_switch_status": MODES_OFF,
                 "get_helper_sync_status": IN_SYNC, "agentic_test_llm": {"success": True}, "is_capturing": True,
                 "get_attack_pattern_detector_status": {"running": True, "adjudication_mode": "deterministic" if leg == "deterministic" else "llm"},
                 "get_divergence_engine_status": {"running": True, "adjudication_mode": "deterministic" if leg == "deterministic" else "llm"},
                 "get_file_monitor_status": {"is_monitoring": True}, "get_coverage_status": {"sensors": [{"sensor": "capture", "state": "running"}]},
                 **answers}
        asked: list = []

        def answer(method, args=None, timeout=0):
            asked.append(method)
            return table.get(method)

        args = argparse.Namespace(leg=leg, subject=subject, expect_core_version="", allow_hub=True, allow_no_llm=True,
                                  set_adjudication="deterministic" if leg == "deterministic" else "keep")
        with mock.patch.multiple(lab, find_cli_binary=lambda: "cli", rpc_or_none=answer, _llm_probe=lambda: "ok",
                                 rpc_text=lambda method: table.get("helper", "Enabled") if method == "get_helper_state" else "2.4.1",
                                 observer_status=lambda: {"agents": []}, agent_cli_versions=lambda agents: {}), \
                mock.patch.dict(os.environ, env if env is not None else HOSTED), contextlib.redirect_stdout(io.StringIO()):
            ok, pf = lab.preflight(args, [])
        return ok, pf, asked

    def test_the_application_with_its_helper_passes(self):
        ok, pf, _ = self.preflight({})
        self.assertTrue(ok, pf["problems"])
        self.assertEqual((pf["helper_state"], pf["not_measured"]), ("Enabled", []))

    def test_a_kill_switch_that_stops_agents_ends_the_run_with_no_setting_changed(self):
        for subject in ("app", "posture"):
            ok, pf, asked = self.preflight({"agentic_get_kill_switch_status": dict(MODES_OFF, policy_mode="enforce")},
                                           subject=subject, leg="deterministic")
            self.assertFalse(ok)
            self.assertIn("kill switch", pf["problems"][0])
            self.assertFalse([m for m in asked if m.startswith("set_")])

    def test_a_daemon_from_before_the_kill_switch_is_measured(self):
        ok, pf, _ = self.preflight({"agentic_get_kill_switch_status": None}, subject="posture")
        self.assertTrue(ok, pf["problems"])
        self.assertFalse(self.preflight({"agentic_get_kill_switch_status": None})[0])

    def test_the_application_without_its_helper_is_refused(self):
        ok, pf, _ = self.preflight({"helper": "Disabled"})
        self.assertFalse(ok)
        self.assertIn("helper", pf["problems"][0])

    def test_somebodys_application_is_not_pinned_to_deterministic(self):
        own = {"GITHUB_ACTIONS": "", "RUNNER_ENVIRONMENT": ""}
        ok, _, asked = self.preflight({}, leg="deterministic", env=own)
        self.assertFalse(ok)
        self.assertFalse([m for m in asked if m.startswith("set_")])
        self.assertTrue(self.preflight({}, leg="deterministic")[0])


class Summary(unittest.TestCase):
    def test_the_summary_names_the_subject_and_what_was_not_measured(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            run = Path(folder)
            pf = {"host": "h", "platform": "macos", "core_version": "2.4.1", "leg": "deterministic", "subject": "app",
                  "helper_state": "Enabled", "not_measured": ["file_events: degraded (no writer)"]}
            lab.write_summary(run, pf, [], argparse.Namespace(perf_reference=""))
            text = (run / "summary.md").read_text(encoding="utf-8")
        self.assertIn("the application with its helper (Enabled)", text)
        self.assertIn("Not measured on this machine: file_events: degraded (no writer)", text)


if __name__ == "__main__":
    unittest.main()
