"""Unit tests of the performance gate, check_regression.py: its sampler
integrity guard, and the statistic it reads for CPU peaks.

The gate compares per-scenario summary.json values; a summary whose sample
count contradicts its own duration/interval came from a bursting or stalled
sampler and must never be used as a comparison basis (baseline -> skipped
with a warning; current -> hard failure, because a bursting sampler
under-reports CPU and would mask a real regression).

Run with:

    python3 -m unittest discover -s tests/perf -p 'test_*.py'
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check_regression.py")


def _write_summary(root: str, platform: str, scenario: str, cpu=(40.0,) * 290 + (100.0,) * 10, **overrides) -> None:
    """A result directory; `cpu`: the one-second samples (None: no file)."""
    summary = {
        "duration_s": 300.0,
        "samples": 300,
        "interval_s": 1.0,
        "cpu_percent_avg": 40.0,
        "cpu_percent_max": 120.0,
        "cpu_percent_p95": 100.0,
        "rss_mb_avg": 400.0,
        "rss_mb_max": 900.0,
        "scenario": scenario,
    }
    summary.update(overrides)
    d = os.path.join(root, platform, scenario)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh)
    if cpu is not None:
        with open(os.path.join(d, "samples.jsonl"), "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps({"cpu_percent": value}) + "\n" for value in cpu)


def _run_gate(current: str, baseline: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, SCRIPT, "--current", current, "--baseline", baseline, "--threshold", "1.00"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, proc.stdout


class SamplerIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cur = os.path.join(self.tmp.name, "current")
        self.base = os.path.join(self.tmp.name, "baseline")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_healthy_pair_passes(self) -> None:
        _write_summary(self.cur, "windows-x64", "all")
        _write_summary(self.base, "windows-x64", "all")
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)
        self.assertNotIn("sampler", out)

    def test_bursting_baseline_is_skipped_not_compared(self) -> None:
        # The posture run 34019482048 windows-x64 `all` shape: 3,320 samples
        # in 300 s and a diluted 9.8% CPU average. A healthy 43% current run
        # must not be reported as a +343% regression against it.
        _write_summary(self.cur, "windows-x64", "all", cpu_percent_avg=43.4)
        _write_summary(self.base, "windows-x64", "all", samples=3320, cpu_percent_avg=9.8)
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN", out)
        self.assertIn("sampler burst", out)
        self.assertIn("PASS", out)
        self.assertNotIn("+343", out)

    def test_bursting_current_fails_even_without_regression(self) -> None:
        _write_summary(self.cur, "windows-x64", "all", samples=3320, cpu_percent_avg=9.8)
        _write_summary(self.base, "windows-x64", "all")
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL", out)
        self.assertIn("CURRENT run failed sampler integrity", out)

    def test_stalled_current_fails(self) -> None:
        _write_summary(self.cur, "ubuntu-x64", "capture", samples=120)
        _write_summary(self.base, "ubuntu-x64", "capture")
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 1, out)
        self.assertIn("sampler stalled", out)

    def test_real_regression_still_fails(self) -> None:
        _write_summary(self.cur, "ubuntu-x64", "idle", cpu_percent_avg=30.0, rss_mb_avg=400.0)
        _write_summary(self.base, "ubuntu-x64", "idle", cpu_percent_avg=5.0, rss_mb_avg=400.0)
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 1, out)
        self.assertIn("regressed beyond", out)

    def test_median_of_several_baselines_ignores_a_lucky_outlier(self) -> None:
        # Run 34066664217: the macos lanscan window missed the LAN-scan burst
        # while every other green run had it. As the sole baseline it failed
        # healthy runs; as one of three it is outvoted.
        burst = (5.0,) * 290 + (150.0,) * 10
        _write_summary(self.cur, "macos-arm64", "lanscan", cpu=burst)
        b1 = os.path.join(self.tmp.name, "b1")
        b2 = os.path.join(self.tmp.name, "b2")
        b3 = os.path.join(self.tmp.name, "b3")
        _write_summary(b1, "macos-arm64", "lanscan", cpu=(5.0,) * 290 + (20.8,) * 10)
        _write_summary(b2, "macos-arm64", "lanscan", cpu=burst)
        _write_summary(b3, "macos-arm64", "lanscan", cpu=burst)
        rc_single, out_single = _run_gate(self.cur, b1)
        self.assertEqual(rc_single, 1, out_single)
        proc = subprocess.run(
            [sys.executable, SCRIPT, "--current", self.cur,
             "--baseline", b1, "--baseline", b2, "--baseline", b3,
             "--baseline", os.path.join(self.tmp.name, "missing"),
             "--threshold", "1.00"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("median of 3 baseline", proc.stdout)

    def test_hub_idle_360s_window_is_healthy(self) -> None:
        # run_scenario.sh bumps hub_idle to 360 s; 360 samples is the
        # expected count, not a burst.
        _write_summary(self.cur, "macos-arm64", "hub_idle", duration_s=360.0, samples=360)
        _write_summary(self.base, "macos-arm64", "hub_idle", duration_s=360.0, samples=360)
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("sampler", out)


class SustainedCpuTests(unittest.TestCase):
    """The peak the gate compares is the fifth highest one-second sample."""

    # The Windows lanscan scenario of the green runs: a few percent, with one
    # sample of 15.
    QUIET = (2.0,) * 290 + (8.0,) * 9 + (15.6,)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cur = os.path.join(self.tmp.name, "current")
        self.base = os.path.join(self.tmp.name, "baseline")
        _write_summary(self.base, "windows-x64", "lanscan", cpu=self.QUIET, cpu_percent_avg=2.2, cpu_percent_max=15.6)

    def gate(self, cpu, scenario="lanscan", **summary) -> tuple[int, str]:
        _write_summary(self.cur, "windows-x64", scenario, cpu=cpu, cpu_percent_avg=2.6, **summary)
        return _run_gate(self.cur, self.base)

    def test_one_second_of_a_child_process_is_no_regression(self) -> None:
        # Run 42111835801: the same binary read 116.9, 14.1 and 9.4.
        rc, out = self.gate(self.QUIET[1:] + (116.9,), cpu_percent_max=116.9)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)

    def test_five_busy_seconds_are_one(self) -> None:
        rc, out = self.gate(self.QUIET[5:] + (100.0,) * 5, cpu_percent_max=100.0)
        self.assertEqual(rc, 1, out)
        self.assertIn("| windows-x64 | lanscan | CPU sustained % | 8.00 | 100.00 |", out)

    def test_a_result_without_its_samples_fails(self) -> None:
        rc, out = self.gate(None)
        self.assertEqual(rc, 1, out)
        self.assertIn("the sustained CPU is unknown", out)

    def test_a_baseline_without_its_samples_still_compares_the_rest(self) -> None:
        os.remove(os.path.join(self.base, "windows-x64", "lanscan", "samples.jsonl"))
        rc, out = self.gate((2.0,) * 200 + (100.0,) * 100)
        self.assertEqual(rc, 0, out)
        self.assertIn("compared 3 metric(s)", out)


class BaselineUnderTheFloorTests(unittest.TestCase):
    """An idle daemon reads 0.4 % of a core: under the floor, and compared
    all the same."""

    IDLE = (0.0,) * 280 + (1.6,) * 20

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cur = os.path.join(self.tmp.name, "current")
        self.base = os.path.join(self.tmp.name, "baseline")
        _write_summary(self.base, "ubuntu-x64", "idle", cpu=self.IDLE, cpu_percent_avg=0.4)

    def test_noise_is_no_regression(self) -> None:
        _write_summary(self.cur, "ubuntu-x64", "idle", cpu=(0.0,) * 280 + (14.0,) * 20, cpu_percent_avg=1.9)
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 0, out)
        self.assertIn("compared 4 metric(s)", out)

    def test_an_idle_daemon_that_works_is_one(self) -> None:
        _write_summary(self.cur, "ubuntu-x64", "idle", cpu=(25.0,) * 300, cpu_percent_avg=25.0)
        rc, out = _run_gate(self.cur, self.base)
        self.assertEqual(rc, 1, out)
        self.assertIn("| ubuntu-x64 | idle | CPU avg % | 0.40 | 25.00 | +2400.0% | +100% | 1 |", out)
        self.assertIn("| ubuntu-x64 | idle | CPU sustained % |", out)


if __name__ == "__main__":
    unittest.main()
