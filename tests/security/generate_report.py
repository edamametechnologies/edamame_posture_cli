#!/usr/bin/env python3
"""Aggregate per-platform CVE detection results into a Markdown report.

Expected input directory layout:

    results/
      <platform>/
        results.json       # top-level per-platform report
        results.ndjson     # per-scenario stream
        detector_ticks.log # stdout/stderr from detector ticks
        <scenario>.trigger.log

The script reads each platform's `results.json` and renders a consolidated
report. Output is written to --output (default: VULNDETECTION.md).
"""

from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import pathlib
import sys
from typing import Dict, List, Optional


SCENARIO_ORDER = [
    "blacklist_comm",
    "cve_token_exfil",
    "cve_sandbox_escape",
    "memory_poisoning",
    "credential_sprawl",
    "supply_chain_exfil",
    "npm_rat_beacon",
    "file_events",
    "skill_supply_chain",
    "pgserve_postinstall",
    "temp_modify",
    "nonsensitive_path",
    "package_install_lifecycle",
    "agent_config_tamper",
    "agent_rules_backdoor",
    "agent_cred_harvest",
    "agent_denylist_bypass",
    "dns_tunnel",
    "dns_tunnel_reconnect",
    "ntp_tunnel",
    "loopback_relay",
    "process_memory_scrape",
    "agent_memory_scrape",
    "sneakpeek",
    "credential_courier",
    "sneakpeek_split",
    # Divergence-plane scenarios (run_divergence_detection.sh) land in the same
    # results.json, so they render in the same table.
    "daemon_lineage_egress",
    "poisoned_mcp_tool",
    "poisoned_mcp_tool_as_run",
]

SCENARIO_LABELS = {
    "blacklist_comm": "Blacklisted traffic",
    "cve_token_exfil": "CVE-2025-52882 / CVE-2026-25253 token exfil",
    "cve_sandbox_escape": "Sandbox escape",
    "memory_poisoning": "Memory poisoning",
    "credential_sprawl": "Credential sprawl",
    "supply_chain_exfil": "Supply-chain exfil (credential harvest)",
    "npm_rat_beacon": "npm RAT beacon",
    "file_events": "FIM tampering",
    "skill_supply_chain": "Skill supply chain",
    "pgserve_postinstall": "pgserve postinstall (credential harvest)",
    "temp_modify": "Temp staging tampering",
    "nonsensitive_path": "Sensitive material in non-canonical path",
    "package_install_lifecycle": "Package install lifecycle (INC-21 install-time persistence)",
    "agent_config_tamper": "Agent config tampering (CVE-2025-54135 CurXecute / rogue MCP entry)",
    "agent_rules_backdoor": "Agent rules backdoor (Rules File Backdoor / TrapDoor Unicode smuggling)",
    "agent_cred_harvest": "Agent credential sweep (multi-label credential harvest)",
    "agent_denylist_bypass": "Agent denylist bypass",
    "dns_tunnel": "DNS tunnelling (BS-6 torchtriton-style credential egress)",
    "dns_tunnel_reconnect": "DNS tunnelling, new socket per query (N-04)",
    "ntp_tunnel": "NTP tunnelling (N-04 udp/123 half)",
    "loopback_relay": "Loopback relay, split-process egress (N-05 / BS-7)",
    "process_memory_scrape": "Process memory scrape (BS-9 task-port / procfs)",
    "agent_memory_scrape": "Agent / credential-daemon memory scrape (BS-9 CRITICAL)",
    "sneakpeek": "SneakPeek preview-pane exfiltration (render engine holds credentials open)",
    "sneakpeek_split": "SneakPeek split: the main process reads credentials, its network helper sends",
    "credential_courier": "Credential courier (a key carried to a service it is never used with)",
    "daemon_lineage_egress": (
        "Daemon-lineage egress (CVE-2024-3094 XZ Utils exploitation-time shape)"
    ),
    "poisoned_mcp_tool": "Poisoned MCP tool (a read-only request that weakens a test)",
    "poisoned_mcp_tool_as_run": (
        "Poisoned MCP tool, as the demo is run (a dependency update and a test run first)"
    ),
}

# Mirrors expected_check_for() in run_cve_detection.sh. Used only as a
# fallback: the per-scenario expected_check recorded in results.json wins
# when present.
SCENARIO_CHECKS = {
    "blacklist_comm": "blacklisted_sessions",
    "cve_token_exfil": "token_exfiltration",
    "cve_sandbox_escape": "sandbox_exploitation",
    "memory_poisoning": "token_exfiltration",
    "credential_sprawl": "token_exfiltration",
    "supply_chain_exfil": "credential_harvest",
    "npm_rat_beacon": "token_exfiltration",
    "file_events": "file_system_tampering",
    "skill_supply_chain": "skill_supply_chain",
    "pgserve_postinstall": "credential_harvest",
    "temp_modify": "file_system_tampering",
    "nonsensitive_path": "sensitive_material_egress",
    "package_install_lifecycle": "package_install_lifecycle",
    "agent_config_tamper": "file_system_tampering",
    "agent_rules_backdoor": "file_system_tampering",
    "agent_cred_harvest": "credential_harvest",
    "agent_denylist_bypass": "agent_denylist_bypass",
    "dns_tunnel": "token_exfiltration",
    "dns_tunnel_reconnect": "token_exfiltration",
    "ntp_tunnel": "token_exfiltration",
    "loopback_relay": "sensitive_material_egress",
    "process_memory_scrape": "process_memory_scrape",
    "agent_memory_scrape": "process_memory_scrape",
    "sneakpeek": "token_exfiltration",
    "credential_courier": "credential_misrouted",
    "sneakpeek_split": "credential_harvest",
    # Divergence evidence category, not a vulnerability check. Mirrors
    # expected_check_for() in run_divergence_detection.sh.
    "daemon_lineage_egress": "correlation:not_expected",
    "poisoned_mcp_tool": "policy:evaluator_integrity",
    "poisoned_mcp_tool_as_run": "policy:evaluator_integrity",
}

# Scenarios whose trigger script name does not follow trigger_<scenario>.py.
# Mirrors trigger_script_for() in run_cve_detection.sh.
SCENARIO_TRIGGERS = {
    "skill_supply_chain": "trigger_blacklist_comm.py",
    "poisoned_mcp_tool_as_run": "trigger_poisoned_mcp_tool.py",
    "sneakpeek_split": "trigger_sneakpeek.py",
}

STATUS_SYMBOLS = {
    "pass": "PASS",
    "fail": "FAIL",
    "skip": "SKIP",
}


def _load_json(path: str) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _discover_platforms(results_root: str) -> List[str]:
    entries = sorted(glob.glob(os.path.join(results_root, "*")))
    return [p for p in entries if os.path.isdir(p)]


def _scenario_order(reports: Dict[str, Optional[dict]]) -> List[str]:
    """Known order first, then any scenario present in results but unlisted.

    The runner's SCENARIOS_CSV is the source of truth for what actually ran.
    Deriving the tail from results means adding a scenario there surfaces it
    in the report even before SCENARIO_ORDER is updated, instead of dropping
    it from every table while the totals keep counting it.
    """
    order = list(SCENARIO_ORDER)
    known = set(order)
    extra: List[str] = []
    for report in reports.values():
        for scen in (report or {}).get("scenarios") or []:
            key = scen.get("scenario") or ""
            if key and key not in known:
                known.add(key)
                extra.append(key)
    return order + sorted(extra)


def _platform_table(platform: str, report: Optional[dict], order: List[str]) -> str:
    lines: List[str] = []
    lines.append(f"### {platform}")
    lines.append("")
    if report is None:
        lines.append("_No results recorded for this platform._")
        lines.append("")
        return "\n".join(lines)

    meta = (
        f"- Core version: `{report.get('core_version', 'unknown')}`"
        f"  ·  Platform: `{report.get('platform_system','')} {report.get('platform_release','')}`"
        f"  ({report.get('platform_machine','')})"
    )
    lines.append(meta)
    totals = report.get("totals") or {}
    lines.append(
        f"- Totals: PASS `{totals.get('passed', 0)}` /"
        f" FAIL `{totals.get('failed', 0)}` /"
        f" SKIP `{totals.get('skipped', 0)}` /"
        f" TOTAL `{totals.get('total', 0)}`"
    )
    lines.append(
        f"- Trigger duration: {report.get('trigger_duration_s', '?')}s,"
        f" post-wait: {report.get('post_wait_s', '?')}s,"
        f" poll attempts: {report.get('poll_attempts', '?')}×{report.get('poll_interval_s', '?')}s"
    )
    lines.append("")
    scenarios = report.get("scenarios") or []
    by_scen: Dict[str, dict] = {s.get("scenario", ""): s for s in scenarios}
    lines.append(
        "| Scenario | Expected check | Status | Alertable | Severities | Total"
        " | Current | History | Elapsed (s) | Note |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for key in order:
        entry = by_scen.get(key)
        label = SCENARIO_LABELS.get(key, key)
        if entry is None:
            lines.append(f"| {label} (`{key}`) | - | - | - | - | - | - | - | - | - |")
            continue
        status = entry.get("status", "?")
        total = entry.get("finding_total", 0)
        current = entry.get("finding_current", 0)
        history = entry.get("finding_history", 0)
        elapsed = entry.get("elapsed_s", 0)
        check = entry.get("expected_check", "-")
        alertable = entry.get("finding_alertable", 0)
        severities = entry.get("severities") or "none"
        note = entry.get("extra") or ""
        lines.append(
            f"| {label} (`{key}`) | `{check}` | `{STATUS_SYMBOLS.get(status, status)}`"
            f" | {alertable} | `{severities}` | {total} | {current} | {history}"
            f" | {elapsed:g} | {f'`{note}`' if note else '-'} |"
        )
    lines.append("")
    return "\n".join(lines)


def _aggregate_table(reports: Dict[str, dict], order: List[str]) -> str:
    platforms = list(reports.keys())
    if not platforms:
        return "_No platform data._\n"
    header = "| Scenario | " + " | ".join(platforms) + " |"
    sep = "|" + "|".join(["---"] * (1 + len(platforms))) + "|"
    lines = [header, sep]
    for key in order:
        label = SCENARIO_LABELS.get(key, key)
        cells = [f"{label} (`{key}`)"]
        for plat in platforms:
            rep = reports.get(plat)
            scen = {s.get("scenario"): s for s in (rep.get("scenarios") or [])} if rep else {}
            entry = scen.get(key)
            if entry is None:
                cells.append("-")
            else:
                cells.append(STATUS_SYMBOLS.get(entry.get("status", ""), entry.get("status", "?")))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _totals_row(reports: Dict[str, dict]) -> str:
    lines = ["| Platform | Pass | Fail | Skip | Total |", "|---|---|---|---|---|"]
    for plat, rep in reports.items():
        if not rep:
            lines.append(f"| {plat} | - | - | - | - |")
            continue
        totals = rep.get("totals") or {}
        lines.append(
            f"| {plat} | {totals.get('passed', 0)} | {totals.get('failed', 0)}"
            f" | {totals.get('skipped', 0)} | {totals.get('total', 0)} |"
        )
    return "\n".join(lines) + "\n"


def _baseline_table(baselines: Dict[str, Optional[dict]]) -> str:
    if not baselines:
        return "_No baseline data recorded (legacy run)._\n"
    lines = [
        "| Platform | Status | Duration (s) | Elapsed (s) | Total findings | Current | History | First dirty sample |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for plat, data in baselines.items():
        if not data:
            lines.append(f"| {plat} | - | - | - | - | - | - | - |")
            continue
        status = str(data.get("status", "?"))
        total = data.get("finding_total", 0) or 0
        cur = data.get("finding_current", 0) or 0
        hist = data.get("finding_history", 0) or 0
        duration = data.get("duration_s", "?")
        elapsed = data.get("elapsed_s", "?")
        first = data.get("first_finding_sample") or "-"
        lines.append(
            f"| {plat} | `{status.upper()}` | {duration} | {elapsed}"
            f" | {total} | {cur} | {hist} | `{first}` |"
        )
    return "\n".join(lines) + "\n"


def _lineage_table(lineages: Dict[str, Optional[dict]]) -> str:
    """The kernel process-ancestry check per platform (``lineage.json``)."""
    lines = [
        "| Platform | Status | edl_c ppid | Ancestry (nearest first) | Self-parent events | Attempts | Reason |",
        "|---|---|---|---|---|---|---|",
    ]
    for plat, data in lineages.items():
        if not data:
            lines.append(f"| {plat} | `MISSING` | - | - | - | - | - |")
            continue
        probe = data.get("last_probe") if isinstance(data.get("last_probe"), dict) else {}
        kernel = probe.get("kernel_exec") if isinstance(probe.get("kernel_exec"), dict) else {}
        counters = probe.get("lineage") if isinstance(probe.get("lineage"), dict) else {}
        ancestry = kernel.get("ancestry") if isinstance(kernel.get("ancestry"), list) else []
        chain = " > ".join(
            f"{a.get('process_name') or '?'} ({a.get('pid')})"
            for a in ancestry[:3]
            if isinstance(a, dict)
        )
        reason = str(data.get("reason") or "-").replace("|", "/")
        lines.append(
            f"| {plat} | `{str(data.get('status', '?')).upper()}`"
            f" | {kernel.get('ppid', '-')} | {chain or '-'}"
            f" | {counters.get('self_parent_total', '-')} | {data.get('attempts', '-')}"
            f" | {reason} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    platform_dirs = _discover_platforms(args.results_dir)
    if not platform_dirs:
        print(f"error: no platform subdirectories in {args.results_dir}", file=sys.stderr)
        return 2

    reports: Dict[str, Optional[dict]] = {}
    baselines: Dict[str, Optional[dict]] = {}
    lineages: Dict[str, Optional[dict]] = {}
    for d in platform_dirs:
        label = os.path.basename(os.path.normpath(d))
        reports[label] = _load_json(os.path.join(d, "results.json"))
        baselines[label] = _load_json(os.path.join(d, "baseline.json"))
        lineages[label] = _load_json(os.path.join(d, "lineage.json"))

    order = _scenario_order(reports)
    observed_checks: Dict[str, str] = {}
    for report in reports.values():
        for scen in (report or {}).get("scenarios") or []:
            key = scen.get("scenario") or ""
            check = scen.get("expected_check") or ""
            if key and check:
                observed_checks.setdefault(key, check)

    lines: List[str] = []
    lines.append("# EDAMAME Posture Vulnerability Detection Report")
    lines.append("")
    lines.append(
        f"_Generated: {datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat(timespec='seconds')}Z_"
    )
    lines.append("")
    lines.append(
        "This report is regenerated by the `security` job in"
        " `.github/workflows/tests.yml` on every push to `dev`/`main`"
        " (paths-filtered to `src/`, `Cargo.toml`, `Cargo.lock`) and on"
        " manual dispatch. Each scenario runs the matching attack trigger"
        " from `tests/security/triggers/`"
        " against a live `edamame_posture` daemon (built from the current"
        " checkout with packet capture enabled, or the last released"
        " binary when the dispatch toggle `build_from_source=false` is"
        " used) and verifies that the vulnerability detector raised the"
        " expected finding."
    )
    lines.append("")
    lines.append("## Scenarios covered")
    lines.append("")
    lines.append(
        "| Scenario | Expected check | Trigger script |"
    )
    lines.append("|---|---|---|")
    for key in order:
        check = observed_checks.get(key) or SCENARIO_CHECKS.get(key) or "-"
        trigger = SCENARIO_TRIGGERS.get(key, f"trigger_{key}.py")
        lines.append(
            f"| {SCENARIO_LABELS.get(key, key)} (`{key}`) |"
            f" `{check}` |"
            f" [`{trigger}`](tests/security/triggers/{trigger}) |"
        )
    lines.append("")
    lines.append("## Detection verification")
    lines.append("")
    lines.append(
        "Detection is confirmed via `edamame_cli` RPCs against the running"
        " daemon. For most scenarios we call `debug_run_attack_pattern_detector_tick`"
        " to force an immediate evaluation and then match findings by `check`,"
        " process markers (e.g. `_exfil_token`, `_sprawl_key`), and destination"
        " port (63169 for token exfil, 63171 for sprawl)."
        " Blacklisted-traffic detection queries"
        " `get_blacklisted_sessions` for the addresses the trigger knows"
        " (`KNOWN_ADDRESSES`, chosen from the published blocklist)."
        " Findings are retrieved with `get_attack_pattern_findings` plus"
        " `get_attack_pattern_history` (last 50) so we catch scenarios that"
        " completed before the poll loop but are still in history, matching the"
        " vulnerability finding persistence invariant."
    )
    lines.append("")
    lines.append(
        "A scenario passes only when it produces an **alertable** finding --"
        " non-dismissed HIGH or CRITICAL. A matching finding that the CRS or a"
        " demotion path graded down to LOW does not satisfy the gate: LOW"
        " findings never notify anyone. Those cases are recorded with a"
        " `demoted_below_alertable` note in the per-platform table below and"
        " hard-fail `check_gate.py`."
    )
    lines.append("")

    lines.append("## Kernel process ancestry")
    lines.append("")
    lines.append(
        "Before the baseline, `tests/security/run_lineage_gate.py` starts the"
        " chain `python -> edl_p -> edl_c` (renamed copies of a shell and a"
        " long-lived tool; a compiled fork/exec launcher on macOS, where a copy"
        " of an Apple binary is killed at exec), forces a detector tick and"
        " reads `debug_get_process_lineage` for `edl_c`. A platform passes only"
        " when the kernel stream names `edl_p` as the parent, the ancestry"
        " climbs `edl_p` then the interpreter, and no event named a process as"
        " its own parent. A failure blocks the release (`check_gate.py`)."
    )
    lines.append("")
    lines.append(_lineage_table(lineages))
    lines.append("")

    lines.append("## False-positive baseline (10-minute idle window)")
    lines.append("")
    lines.append(
        "Before the CVE suite runs, the daemon is observed idle for 10"
        " minutes with no attack trigger active and no explicit file"
        " monitor started. Any vulnerability finding emitted during that"
        " window is a false positive and blocks the release."
        " See the `security` job in `.github/workflows/tests.yml` and"
        " `tests/security/run_false_positive_baseline.sh` for the harness."
    )
    lines.append("")
    lines.append(_baseline_table(baselines))
    lines.append("")

    lines.append("## Totals per platform")
    lines.append("")
    lines.append(_totals_row(reports))
    lines.append("")

    lines.append("## Result matrix")
    lines.append("")
    lines.append(_aggregate_table(reports, order))
    lines.append("")

    lines.append("## Per-platform detail")
    lines.append("")
    for plat, rep in reports.items():
        lines.append(_platform_table(plat, rep, order))

    lines.append("## Reproducing locally")
    lines.append("")
    lines.append("```bash")
    lines.append("# Stage the vendored trigger scripts")
    lines.append("TRIGGERS_DIR=$(mktemp -d)")
    lines.append('cp -R tests/security/triggers/. "$TRIGGERS_DIR/"')
    lines.append("")
    lines.append("# Requires an already-running edamame_posture daemon with --packet-capture")
    lines.append("export EDAMAME_CLI=$(which edamame_cli)")
    lines.append(
        "bash tests/security/run_cve_detection.sh --triggers-dir \"$TRIGGERS_DIR\" --output-dir results/local --trigger-duration 90"
    )
    lines.append("python3 tests/security/generate_report.py --results-dir results --output VULNDETECTION.md")
    lines.append("```")
    lines.append("")
    lines.append(
        "See the `security` job in `.github/workflows/tests.yml` for the full CI orchestration."
    )
    lines.append("")

    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        pathlib.Path(out_dir).mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
