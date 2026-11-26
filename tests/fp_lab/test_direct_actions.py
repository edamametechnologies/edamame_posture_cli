#!/usr/bin/env python3
"""Tests for tests/fp_lab/direct_actions.py's pure parts: which folders in a
temp directory are a WiX Burn bundle's clean room, and which of them a run
created: the fact `direct-signed-installer-per-user-temp` must show to count
as delivered (FP-WIN-53). Nothing here runs an installer.

    python3 -m unittest discover -s tests/fp_lab -p 'test_*.py'
    python3 tests/fp_lab/test_direct_actions.py
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "e2e"))

import direct_actions as actions  # noqa: E402


class BurnCleanRooms(unittest.TestCase):
    def test_only_a_brace_guid_folder_holding_cr_is_a_clean_room(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "{76826394-CFF1-43D4-BFEE-E57D554D4E7A}" / ".cr").mkdir(parents=True)
            # The working folder: `.ba` and `.be`, no clean room.
            (root / "{43A41A2F-FF63-469C-BB47-011C0E594DD6}" / ".ba").mkdir(parents=True)
            # The lab's own download tree: a GUID without braces.
            (root / "7DA3F4E3-B7BA-40AC-A9F2-11BEF31411D9" / ".cr").mkdir(parents=True)
            (root / "{not-a-guid}" / ".cr").mkdir(parents=True)
            (root / "{11111111-2222-3333-4444-555555555555}").write_text("a file", encoding="utf-8")
            (root / "{66666666-7777-8888-9999-AAAAAAAAAAAA}").mkdir()
            (root / "{66666666-7777-8888-9999-AAAAAAAAAAAA}" / ".cr").write_text("a file", encoding="utf-8")
            self.assertEqual(actions.burn_clean_rooms(root), ["{76826394-CFF1-43D4-BFEE-E57D554D4E7A}"])

    def test_a_missing_directory_has_none(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(actions.burn_clean_rooms(Path(directory) / "gone"), [])


class CleanRoomsOfARun(unittest.TestCase):
    def test_only_a_room_that_appeared_during_the_run_counts(self):
        before = ["{11111111-2222-3333-4444-555555555555}"]
        seen = ["{11111111-2222-3333-4444-555555555555}",
                "{76826394-CFF1-43D4-BFEE-E57D554D4E7A}"]
        self.assertEqual(actions.new_clean_rooms(before, seen),
                         ["{76826394-CFF1-43D4-BFEE-E57D554D4E7A}"])
        # A room left by an earlier run, and nothing else: not this run's.
        self.assertEqual(actions.new_clean_rooms(before, before), [])
        self.assertEqual(actions.new_clean_rooms([], []), [])
        # A room that was there before and is gone: still not this run's.
        self.assertEqual(actions.new_clean_rooms(before, []), [])


class PerUserCase(unittest.TestCase):
    """`direct-signed-installer-per-user-temp` is a case of its own, so the
    elevated case's result does not depend on it."""

    def test_the_per_user_run_is_its_own_action_and_scenario(self):
        import scenarios

        by_id = scenarios.by_id()
        per_user = by_id["direct-signed-installer-per-user-temp"]
        elevated = by_id["direct-signed-installer-bootstrapper-temp"]
        self.assertEqual(per_user.action, "signed_installer_per_user_temp")
        self.assertEqual(per_user.platforms, ("windows",))
        self.assertEqual(per_user.fp_class, "FP-WIN-53")
        self.assertNotEqual(per_user.action, elevated.action)
        self.assertIn(per_user.action, actions.ACTIONS)
        # The notes say what the hosted lab does not exercise.
        self.assertIn("standalone", per_user.notes)
        self.assertEqual(scenarios.validate(), [])

    def test_off_an_elevated_windows_lab_it_is_not_delivered_and_runs_nothing(self):
        # On this host (not Windows, or not elevated) the action returns at
        # once: no download, no run.
        if actions._is_windows() and actions._windows_is_elevated():
            self.skipTest("an elevated Windows lab runs the installer")
        with tempfile.TemporaryDirectory() as directory:
            delivered, detail = actions.signed_installer_per_user_temp(Path(directory))
        self.assertFalse(delivered)
        self.assertTrue(detail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
