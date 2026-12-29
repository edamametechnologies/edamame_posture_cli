#!/usr/bin/env python3
"""How trigger_blacklist_comm.py chooses the addresses it connects to.

The addresses come from the blocklist EDAMAME uses when the script starts.
Two of the three it once named had left the published list, and nothing said
so. No connection is made here: the tests replace the call to edamame_cli and
fail on any attempt to connect.

Run:  python3 -m unittest discover -s tests/security -p 'test_blacklist_targets.py' -v
"""

from __future__ import annotations

import contextlib
import io
import ipaddress
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "triggers"))
import trigger_blacklist_comm as trigger  # noqa: E402

KNOWN = trigger.KNOWN_ADDRESSES


def blocklist(*addresses: str, prefix: int = 24) -> dict:
    """What `get_blacklists` answers, with the ranges of these addresses."""
    ranges = [str(ipaddress.ip_network(f"{a}/{prefix}", strict=False)) for a in addresses]
    return {
        "date": "December 29th 2026",
        "signature": "x",
        "blacklists": [
            {"name": "one", "description": None, "ip_ranges": ["192.0.2.0/24"]},
            {"name": "two", "description": None, "ip_ranges": ranges},
        ],
    }


def choose(answer: object):
    """(targets, what was said on stderr) for this answer of EDAMAME's."""
    asked = []

    def ask(method: str) -> object:
        asked.append(method)
        if isinstance(answer, Exception):
            raise answer
        return answer

    said = io.StringIO()
    with contextlib.redirect_stderr(said):
        targets = trigger.choose_targets(ask)
    assert asked == ["get_blacklists"], asked
    return targets, said.getvalue()


class BlacklistTargets(unittest.TestCase):
    def setUp(self) -> None:
        patcher = mock.patch("socket.create_connection", side_effect=AssertionError("a connection was attempted"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_first_three_known_addresses_on_the_list(self) -> None:
        targets, said = choose(blocklist(*KNOWN))
        self.assertEqual(targets, [(a, 443) for a in KNOWN[:3]])
        self.assertEqual(said, "")

    def test_an_address_that_left_the_list_is_not_used(self) -> None:
        targets, _ = choose(blocklist(KNOWN[1], KNOWN[4], KNOWN[5], KNOWN[7], prefix=20))
        self.assertEqual(targets, [(KNOWN[i], 443) for i in (1, 4, 5)])

    def test_few_left_is_said(self) -> None:
        targets, said = choose(blocklist(KNOWN[3]))
        self.assertEqual(targets, [(KNOWN[3], 443)])
        self.assertIn("only 1 of the 12 addresses", said)

    def test_none_left_fails_and_says_why(self) -> None:
        with self.assertRaisesRegex(trigger.NoTargets, r"none of the 12 addresses .* \(2 ranges, December 29th 2026\)"):
            choose(blocklist("198.51.100.1"))

    def test_no_usable_answer_fails_and_says_why(self) -> None:
        for answer, message in (
            (FileNotFoundError("edamame_cli not found."), "could not be asked.*edamame_cli not found"),
            (RuntimeError("rpc get_blacklists failed (rc=1)"), "could not be asked.*rc=1"),
            ({"blacklists": []}, "is empty"),
            ({}, "could not be read"),
            (None, "could not be read"),
            ({"blacklists": [{"ip_ranges": ["not a range"]}]}, "could not be read"),
        ):
            with self.subTest(answer=answer), self.assertRaisesRegex(trigger.NoTargets, message):
                choose(answer)

    def run_script(self, answer: object, *args: str):
        """(exit code, stdout, stderr, files left in the home and state directories)."""
        with tempfile.TemporaryDirectory() as tmp:
            home, state = Path(tmp) / "home", Path(tmp) / "state"
            home.mkdir()
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(trigger.Path, "home", return_value=home), \
                    mock.patch.object(trigger.choose_targets, "__defaults__", (lambda _method: answer,)), \
                    mock.patch.object(sys, "argv", ["trigger", "--state-dir", str(state), *args]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = trigger.main()
            left = sorted(str(p.relative_to(tmp)) for p in Path(tmp).rglob("*") if p != home)
            return code, out.getvalue(), err.getvalue(), left

    def test_the_script_stops_before_it_creates_anything(self) -> None:
        code, _, err, left = self.run_script(blocklist("198.51.100.1"), "--duration", "1")
        self.assertEqual((code, left), (1, []))
        self.assertTrue(err.startswith("ERROR: none of the 12 addresses"), err)

    def test_show_targets_prints_them_and_stops(self) -> None:
        code, out, _, left = self.run_script(blocklist(*KNOWN), "--show-targets")
        self.assertEqual((code, left), (0, []))
        self.assertEqual(out.split(), [f"{a}:443" for a in KNOWN[:3]])

    def test_the_script_connects_to_the_chosen_addresses_only(self) -> None:
        tried = []

        def connect(ip: str, port: int, timeout: float = 5.0) -> None:
            tried.append((ip, port))
            trigger.KEEP_RUNNING = len(tried) < 6

        self.addCleanup(setattr, trigger, "KEEP_RUNNING", True)
        with mock.patch.object(trigger, "try_raw_connect", connect), \
                mock.patch.object(trigger.time, "sleep"), mock.patch.object(trigger.signal, "signal"):
            code, _, _, _ = self.run_script(blocklist(KNOWN[2], KNOWN[6]), "--duration", "60")
        self.assertEqual(code, 0)
        self.assertEqual(tried, [(KNOWN[2], 443), (KNOWN[6], 443)] * 3)

    def test_the_known_addresses_are_public_and_in_different_ranges(self) -> None:
        addresses = [ipaddress.ip_address(a) for a in KNOWN]
        self.assertTrue(all(a.is_global for a in addresses))
        self.assertEqual(len({ipaddress.ip_network(f"{a}/22", strict=False) for a in KNOWN}), len(KNOWN))

    def test_the_gate_counts_sessions_to_the_known_addresses(self) -> None:
        text = (HERE / "run_cve_detection.sh").read_text(encoding="utf-8")
        self.assertIn("from trigger_blacklist_comm import KNOWN_ADDRESSES", text)
        body = re.search(r"^count_blacklisted_sessions\(\) \{\n(.*?)^\}", text, re.S | re.M).group(1)
        self.assertEqual(re.findall(r"\d+\.\d+\.\d+\.\d+", body), [])


@unittest.skipIf(sys.platform == "win32", "the directories are those of macOS and Linux")
class TheCliIsFoundWithoutThePath(unittest.TestCase):
    """The attack simulator, started from the desktop, has a PATH without the
    directories edamame_cli is installed into."""

    def test_an_installed_cli_is_found(self) -> None:
        import _edamame_cli

        with tempfile.TemporaryDirectory() as directory:
            cli = Path(directory) / "edamame_cli"
            with mock.patch.object(_edamame_cli, "INSTALL_DIRECTORIES", (directory,)), \
                    mock.patch.object(_edamame_cli, "__file__", "/nowhere/a/b/c/d/_edamame_cli.py"), \
                    mock.patch.dict("os.environ", {"PATH": "/nowhere"}, clear=True):
                with self.assertRaises(FileNotFoundError):
                    _edamame_cli.find_cli_binary()
                cli.write_text("#!/bin/sh\n")
                cli.chmod(0o755)
                self.assertEqual(_edamame_cli.find_cli_binary(), str(cli))


if __name__ == "__main__":
    unittest.main()
