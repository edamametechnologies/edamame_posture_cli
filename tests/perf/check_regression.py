#!/usr/bin/env python3
"""Release-gate check for the performance suite.

Compares the current ``tests/perf`` results against a baseline directory with
the same layout (produced by an earlier run of the same workflow) and exits
non-zero if any (platform, scenario, metric) triple regressed by more than its
per-metric threshold.

GitHub-hosted Azure VMs share host CPU/IO with neighbour tenants, so the
variance profile of each metric is fundamentally different:

- ``*_avg`` metrics (``cpu_percent_avg``, ``rss_mb_avg``) integrate over
  the whole scenario window and are generally more stable than peaks, but
  capture-heavy windows can still exceed +/-100% across same-code consecutive
  runs when shared-runner CPU steal, packet-capture startup, and CloudModel
  refresh work land inside the same 5-minute sample.
- The highest single 1-second CPU sample (``cpu_percent_max``) swings
  between +50% and +600% across same-code runs: scheduler steal hits
  unpredictably, and the sampler counts a child process only when it sees it
  in two samples in a row. The gate does not read it. It reads
  ``cpu_percent_sustained``, the fifth highest sample of the window: what
  the daemon and its children reached in at least five of its seconds.
  Over the 117 runs of tests.yml on main from 2026-09-30 to 2026-12-28 that
  had a baseline, the highest sample alone failed 13 runs and the fifth
  highest none; the one regression of that time (Windows ``all``, average
  7.2% -> 40.1%) fails either way. A whole core busy for five seconds, added
  to the samples of the green runs, fails in 67% of the scenarios (14%
  before the change of statistic and of the floors); one busy for less than
  five seconds is not seen.
- ``rss_mb_max`` is a peak resident-set sample. It is less noisy than
  CPU peak, but it can still catch one-off child-process / first-touch
  startup spikes when the sampler walks the daemon and descendants. The
  gate therefore treats peak RSS as corroborating evidence: it blocks
  only when average RSS also regressed, or when the peak alone exceeds
  the much wider emergency threshold.

The thresholds below mirror this physics: avg metrics gate at +100%
(genuine regressions worth blocking double the steady-state load),
sustained CPU at +200% (can spike on cross-tenant noise without any code
change),
and peak RSS at +100% (memory peak should not double on a no-op release
candidate).

Input layout for both ``--current`` and ``--baseline``::

    <dir>/
      <platform-label>/
        calibration.json
        <scenario>/
          summary.json
          samples.jsonl

We compare the per-scenario ``summary.json`` values, and the sustained CPU
computed here from ``samples.jsonl``, for the baselines too. Metrics that a
side does not carry are skipped; platform/scenario combinations that do not
appear on both sides are skipped too. A current result without its samples
fails: its sustained CPU could not be compared.

Metrics compared:

- ``cpu_percent_avg``
- ``cpu_percent_sustained`` (from ``samples.jsonl``)
- ``rss_mb_avg``
- ``rss_mb_max``

A baseline under the metric's absolute floor counts as the floor, so that a
huge relative increase between two values that are noise is not flagged (an
idle-CPU baseline of 0.03% -> 1.2% is nominally +3,900%), while an increase out
of the noise is: idle CPU of 0.4% fails above 2%, twice its floor of 1%.

Exit codes:

- ``0``: no regression (or baseline was missing / empty; the gate is a
  soft no-op on first runs, but still reports what it did).
- ``1``: at least one regression exceeded the threshold. A Markdown
  summary is printed to stdout so it can be forwarded to
  ``$GITHUB_STEP_SUMMARY``.
- ``2``: the current results directory is empty / unreadable.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from typing import Dict, List, Optional, Tuple


# (summary.json key, human label, absolute floor, fractional regression
# threshold multiplier). The threshold multiplier is applied on top of
# the global --threshold default (so a multiplier of 2.0 doubles the
# headroom for a metric known to be noisy).
METRICS: List[Tuple[str, str, float, float]] = [
    ("cpu_percent_avg", "CPU avg %", 1.0, 1.0),
    # Computed by _sustained_cpu. Neighbour CPU steal on Azure-hosted shared
    # runners still moves it more than the average; double the headroom.
    ("cpu_percent_sustained", "CPU sustained %", 5.0, 2.0),
    ("rss_mb_avg", "RSS avg MB", 10.0, 1.0),
    ("rss_mb_max", "RSS max MB", 10.0, 1.0),
]

"""List of (summary.json key, human label, absolute floor, threshold multiplier).

A baseline value below the floor is replaced by the floor; this avoids false
positives on very small values (e.g. idle CPU percent).

The threshold multiplier scales the global ``--threshold`` for that metric:
  effective_threshold = global_threshold * metric_multiplier * scenario_multiplier
"""

# Peak RSS is useful for catching true memory blowups, but it is too brittle
# as a standalone release blocker. In the sampler used by the perf suite,
# `rss_mb_max` includes short-lived descendants of the daemon. A one-sample
# child-process peak can double `rss_mb_max` while `rss_mb_avg` remains flat.
#
# Gate policy:
#   - if RSS avg also exceeds its effective threshold, RSS max can fail normally
#   - otherwise RSS max only fails if it exceeds this emergency multiplier
#     (default +300%), which catches genuine memory explosions without blocking
#     on isolated one-sample startup/report/update spikes.
RSS_MAX_STANDALONE_MULTIPLIER = 3.0


# Per-scenario threshold multipliers. Some scenarios are intrinsically
# more variable than the steady-state ones because they involve work
# that does not converge inside the 5-minute sampling window:
#
# - ``capture``: packet capture startup on GitHub-hosted runners includes
#   pcap/eBPF initialization, first session analysis, resolver/cache warmup,
#   and CloudModel update/check work. On shared Azure-hosted ubuntu-x64
#   runners, same-code CPU avg can move a little over 2x at low absolute
#   values depending on host steal and network background traffic. A 2x
#   multiplier preserves a release block for a 3x+ capture regression while
#   avoiding repeated false blocks from runner noise.
#
# - ``all``: combines capture, LAN scan, hub reporting, and agentic setup in
#   one 5-minute window. It inherits the startup variance of the component
#   scenarios, so it gets the same moderate multiplier rather than forcing
#   every component to be perfectly phase-aligned with the previous baseline.
#
# - ``llm``: agentic mode with the EDAMAME LLM provider. The local LLM
#   model is downloaded/loaded lazily on first use, then runs inference
#   on captured traffic. Whether and when the model finishes loading
#   inside the 5-minute window depends on host disk speed, network
#   bandwidth and CPU steal. Empirically the same code can produce
#   570 MB / 48% CPU runs (model not yet warm) and 1.4 GB / 240%
#   CPU runs (model warm and inferring) on consecutive ubuntu-x64
#   runners. We still want this scenario in the report for visibility,
#   but a +100% regression gate cannot distinguish "released a slower
#   LLM" from "got a faster runner that warmed the model in time".
#   A 4x multiplier (effective +400%/+800% headroom) tolerates the
#   warm-vs-cold transition while still flagging a 5x+ regression
#   that would indicate a real problem.
#
# - ``lanscan``: discovery scenario that drives ARP/ICMP/mDNS/DNS
#   probes against the runner's RFC1918 subnet plus a 1020-entry
#   gateway candidate sweep. Several inputs whose cost we do not
#   control land in the 5-minute window:
#     * Upstream DNS / mDNS responsiveness (varies with neighbour
#       traffic on the shared Azure subnet).
#     * On-demand decode of `Lazy<String>` CloudModel embedded
#       fallbacks (OUI, vendor_vulns_db, port_vulns_db, ...) when
#       device classification first touches each DB; subsequent
#       reads are pointer loads but the first-touch decode shows
#       up in the avg if it lands inside the sampling window.
#     * Windows subprocess invocation cost (PowerShell-backed
#       lookups + Defender real-time scanning of the spawned
#       processes) which is unusually expensive on shared
#       windows-2022 runners.
#   Empirically this can swing the same code's `cpu_percent_avg`
#   from ~2.5% to ~5.5% on consecutive windows-x64 runs without any
#   real change. A 2x multiplier (effective +200%/+400% headroom)
#   absorbs this without masking a real 3x+ steady-state
#   regression.
SCENARIO_MULTIPLIERS: Dict[str, float] = {
    "all": 2.0,
    "capture": 2.0,
    "llm": 4.0,
    "lanscan": 2.0,
}

# Short rationale string per scenario, used to label the per-scenario
# multiplier in the gate's Markdown output. Keeping this separate from
# ``SCENARIO_MULTIPLIERS`` so that the table renders correctly even if
# someone adds a multiplier without updating the rationale (the table
# falls back to a generic note).
SCENARIO_MULTIPLIER_NOTES: Dict[str, str] = {
    "all": "combined capture/LAN/agentic startup variance on shared runners",
    "capture": "packet-capture startup and first-window CloudModel/network variance",
    "llm": "intrinsic variance from LLM model load/inference timing",
    "lanscan": "intrinsic variance from DNS/mDNS/Defender + on-demand CloudModel fallback decode",
}


# Sampler integrity. A summary whose sample count does not match its own
# duration / interval was not produced by a healthy 1 Hz sampler: the
# windows-x64 `all` baseline of posture run 34019482048 carried 3,320
# samples for 300 s (an early-returning OS sleep made the loop burst a
# dozen readings per second boundary; `cpu_percent(interval=None)` over a
# 1 ms window reads 0) and reported 9.8% CPU where every neighbouring run
# measured 33-43%. Comparing against it flagged healthy runs as +343%
# regressions -- and because the picker only considers successful runs,
# the broken baseline would have been reused indefinitely. A current run
# with the same defect under-reports CPU, which would MASK a regression,
# so it fails the gate; a baseline with it cannot be compared, so the
# scenario is skipped with a warning.
SAMPLER_INTEGRITY_TOLERANCE = 0.25


def _sampler_integrity(summary: dict) -> Optional[str]:
    """Return a human-readable defect description, or None when the summary
    is consistent with its own duration and interval."""
    try:
        samples = int(summary.get("samples"))
        duration = float(summary.get("duration_s"))
        interval = float(summary.get("interval_s") or 1.0)
    except Exception:
        return None
    if duration < 5.0 or interval <= 0:
        return None
    expected = duration / interval
    if samples > expected * (1.0 + SAMPLER_INTEGRITY_TOLERANCE):
        return (
            f"{samples} samples for {duration:.0f}s at {interval:g}s interval"
            f" (expected ~{expected:.0f}): sampler burst, CPU under-reported"
        )
    if samples < expected * (1.0 - SAMPLER_INTEGRITY_TOLERANCE):
        return (
            f"{samples} samples for {duration:.0f}s at {interval:g}s interval"
            f" (expected ~{expected:.0f}): sampler stalled"
        )
    return None


# How many of the one-second samples must reach the sustained CPU.
SUSTAINED_SAMPLES = 5


def _sustained_cpu(path: str) -> Optional[float]:
    """The SUSTAINED_SAMPLES-th highest CPU sample of a samples.jsonl, or
    None when the file holds fewer."""
    values: List[float] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    values.append(float(json.loads(line)["cpu_percent"]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"[gate] WARN: could not read {path}: {exc}", file=sys.stderr)
        return None
    if len(values) < SUSTAINED_SAMPLES:
        return None
    return sorted(values)[-SUSTAINED_SAMPLES]


def _load_summary(path: str) -> Optional[dict]:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        print(f"[gate] WARN: could not read {path}: {exc}", file=sys.stderr)
        return None


def _median_summary(summaries: List[dict]) -> dict:
    """Per-key median across baseline summaries (numeric keys only; a key is
    taken from the summaries that carry it). With one summary this is the
    summary itself."""
    if len(summaries) == 1:
        return dict(summaries[0])
    keys = set()
    for s in summaries:
        keys.update(s.keys())
    out: dict = {}
    for key in keys:
        values = []
        for s in summaries:
            v = s.get(key)
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                continue
            values.append(float(v))
        if not values:
            out[key] = summaries[0].get(key)
            continue
        values.sort()
        mid = len(values) // 2
        out[key] = values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2.0
    return out


def _discover(root: str) -> Dict[str, Dict[str, dict]]:
    out: Dict[str, Dict[str, dict]] = {}
    for plat_dir in sorted(glob.glob(os.path.join(root, "*"))):
        if not os.path.isdir(plat_dir):
            continue
        plat = os.path.basename(plat_dir)
        out[plat] = {}
        for scen_dir in sorted(glob.glob(os.path.join(plat_dir, "*"))):
            if not os.path.isdir(scen_dir):
                continue
            scen = os.path.basename(scen_dir)
            summary = _load_summary(os.path.join(scen_dir, "summary.json"))
            if summary is None:
                continue
            sustained = _sustained_cpu(os.path.join(scen_dir, "samples.jsonl"))
            if sustained is not None:
                summary["cpu_percent_sustained"] = sustained
            out[plat][scen] = summary
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--current", required=True, help="Current results directory")
    ap.add_argument(
        "--baseline",
        required=True,
        action="append",
        help=(
            "Baseline results directory (may be missing on first run). Repeatable:"
            " with several baselines every metric is compared against the"
            " per-(platform, scenario, metric) MEDIAN across the baselines that"
            " carry it, so one lucky or unlucky green run (a lanscan window that"
            " happened to miss the scan burst, a runner-noise spike) cannot"
            " become the sole reference."
        ),
    )
    ap.add_argument(
        "--threshold",
        type=float,
        default=1.00,
        help="Fractional regression threshold. 1.00 => fail if current > 2.00 * baseline",
    )
    args = ap.parse_args()

    cur = _discover(args.current)
    if not cur:
        print(
            f"[gate] ERROR: no platform/scenario data under {args.current}",
            file=sys.stderr,
        )
        return 2

    print("## Performance release gate")
    print()
    print(
        f"Base threshold: current must not exceed baseline by more than"
        f" **{args.threshold * 100:+.0f}%** on any tracked metric."
    )
    print()
    print("| Metric | Effective threshold |")
    print("|---|---|")
    for _, label, _, mult in METRICS:
        eff = args.threshold * mult
        note = "" if mult == 1.0 else f" (x{mult:g} multiplier for runner-noise tolerance)"
        print(f"| {label} | +{eff * 100:.0f}%{note} |")
    print()
    if SCENARIO_MULTIPLIERS:
        print("| Scenario | Threshold multiplier |")
        print("|---|---|")
        for scen, mult in sorted(SCENARIO_MULTIPLIERS.items()):
            note = SCENARIO_MULTIPLIER_NOTES.get(scen, "intrinsic variance")
            print(f"| `{scen}` | x{mult:g} ({note}) |")
        print()

    baseline_dirs = [d for d in args.baseline if os.path.isdir(d)]
    if not baseline_dirs:
        print(
            f"_No baseline available at `{', '.join(args.baseline)}` - first run,"
            " accepting current results as the new baseline._"
        )
        return 0

    bases = [b for b in (_discover(d) for d in baseline_dirs) if b]
    if not bases:
        print(
            f"_Baseline directories `{', '.join(baseline_dirs)}` contained no"
            " summaries - accepting current results as the new baseline._"
        )
        return 0
    if len(bases) > 1:
        print(
            f"_Comparing against the per-metric median of {len(bases)} baseline"
            " runs (a single run is not a reference: e.g. a lanscan sampling window"
            " that missed the scan burst reads 20% where every other run reads 150%)._"
        )
        print()

    regressions: List[Tuple[str, str, str, float, float, float, float, float]] = []
    integrity_failures: List[Tuple[str, str, str]] = []
    skipped_baselines: List[Tuple[str, str, str]] = []
    comparisons = 0
    for plat, scen_map in sorted(cur.items()):
        for scen, cur_summary in sorted(scen_map.items()):
            cur_defect = _sampler_integrity(cur_summary)
            if not cur_defect and "cpu_percent_sustained" not in cur_summary:
                cur_defect = "no readable samples.jsonl: the sustained CPU is unknown"
            if cur_defect:
                integrity_failures.append((plat, scen, cur_defect))
                continue
            candidates = [b.get(plat, {}).get(scen) for b in bases]
            candidates = [b for b in candidates if b]
            if not candidates:
                continue
            healthy = []
            for cand in candidates:
                base_defect = _sampler_integrity(cand)
                if base_defect:
                    skipped_baselines.append((plat, scen, base_defect))
                else:
                    healthy.append(cand)
            if not healthy:
                continue
            base_summary = _median_summary(healthy)

            rss_avg_ratio: Optional[float] = None
            rss_avg_threshold: Optional[float] = None
            try:
                rss_avg_current = float(cur_summary.get("rss_mb_avg"))
                rss_avg_baseline = float(base_summary.get("rss_mb_avg"))
                rss_avg_baseline = max(rss_avg_baseline, 10.0)
                scen_mult_for_rss = SCENARIO_MULTIPLIERS.get(scen, 1.0)
                rss_avg_ratio = (rss_avg_current - rss_avg_baseline) / rss_avg_baseline
                rss_avg_threshold = args.threshold * scen_mult_for_rss
            except Exception:
                rss_avg_ratio = None
                rss_avg_threshold = None

            for key, label, floor, mult in METRICS:
                cv = cur_summary.get(key)
                bv = base_summary.get(key)
                if cv is None or bv is None:
                    continue
                try:
                    cv = float(cv)
                    bv = float(bv)
                except Exception:
                    continue
                comparisons += 1
                reference = max(bv, floor)
                ratio = (cv - reference) / reference
                scen_mult = SCENARIO_MULTIPLIERS.get(scen, 1.0)
                effective_threshold = args.threshold * mult * scen_mult
                if key == "rss_mb_max" and ratio > effective_threshold:
                    avg_also_regressed = (
                        rss_avg_ratio is not None
                        and rss_avg_threshold is not None
                        and rss_avg_ratio > rss_avg_threshold
                    )
                    emergency_threshold = (
                        args.threshold
                        * RSS_MAX_STANDALONE_MULTIPLIER
                        * scen_mult
                    )
                    if not avg_also_regressed and ratio <= emergency_threshold:
                        continue
                if ratio > effective_threshold:
                    regressions.append(
                        (plat, scen, label, bv, cv, ratio, floor, effective_threshold)
                    )

    if skipped_baselines:
        print(
            f"WARN - {len(skipped_baselines)} (platform, scenario) baseline(s) failed"
            " sampler integrity and were not compared (the current run's values"
            " become the next baseline for them):"
        )
        print()
        print("| Platform | Scenario | Baseline defect |")
        print("|---|---|---|")
        for plat, scen, defect in skipped_baselines:
            print(f"| {plat} | {scen} | {defect} |")
        print()
    if integrity_failures:
        print(
            f"FAIL - {len(integrity_failures)} (platform, scenario) result(s) of the"
            " CURRENT run failed sampler integrity; their CPU figures are not"
            " trustworthy and could mask a regression."
        )
        print()
        print("| Platform | Scenario | Current-run defect |")
        print("|---|---|---|")
        for plat, scen, defect in integrity_failures:
            print(f"| {plat} | {scen} | {defect} |")
        print()
    if not regressions:
        if integrity_failures:
            return 1
        print(
            f"PASS - compared {comparisons} metric(s) across"
            f" {sum(len(v) for v in cur.values())} (platform, scenario) tuples."
            " No regression exceeded the threshold."
        )
        return 0

    print(
        f"FAIL - {len(regressions)} metric(s) regressed beyond the"
        " per-metric threshold relative to the baseline run."
    )
    print()
    print("| Platform | Scenario | Metric | Baseline | Current | Change | Threshold | Absolute floor |")
    print("|---|---|---|---|---|---|---|---|")
    for plat, scen, label, bv, cv, ratio, floor, eff in regressions:
        print(
            f"| {plat} | {scen} | {label} |"
            f" {bv:,.2f} | {cv:,.2f} | {ratio * 100:+.1f}% |"
            f" +{eff * 100:.0f}% | {floor:g} |"
        )
    print()
    print("A baseline below its absolute floor counts as the floor.")
    print()
    print(
        "This gate is enforced by the `perf` job in `.github/workflows/tests.yml`. Any regression"
        " here justifies blocking the release (or rolling it back) because it"
        " means `edamame_posture` consumes materially more CPU or memory than"
        " the previous green run."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
