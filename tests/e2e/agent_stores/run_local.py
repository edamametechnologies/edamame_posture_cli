#!/usr/bin/env python3
"""Run the fleet's checks of Cline, Pi and Paseo on this machine: the real
products, a prebuilt posture daemon, and a scripted model in place of a
provider. The drivers and checks are those of the GitHub run
(`run_fleet_monitoring.py`); only the model behind the agents differs.

  sudo python3 run_local.py --posture PATH --cli PATH          macOS, Linux
  python run_local.py --posture PATH --cli PATH --this-account Windows, elevated

On macOS and Linux everything the products write goes below a temporary home,
removed at the end; the daemon keeps its own settings in root's `.edamame` (and,
on macOS, root's preferences), so the run refuses a machine that has that
directory, and removes the one it made. On Windows the daemon reads the profile of
the account it runs as, whatever the environment says: use a disposable machine or
a new account, and say so with `--this-account`. The run refuses an account that
already has a `.cline`, `.pi`, `.paseo` or `.claude` directory, and removes the
ones it made.

No key is needed, and none is passed on: the products get a short list of the
caller's environment (`PASSED`). Needs Python 3.10, Node 24 with npm, a packet
capture library (Npcap on Windows), the rights to capture, and no other EDAMAME
app or daemon running.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
E2E = HERE.parent
sys.path.insert(0, str(E2E))

from agent_harness import (  # noqa: E402
    CLINE_NPM_PKG,
    PASEO_NPM_PKG,
    PI_NPM_PKG,
    WORK_SCENARIOS,
    is_windows,
)

PACKAGES = {
    "cline": CLINE_NPM_PKG,
    "pi": PI_NPM_PKG,
    "paseo": PASEO_NPM_PKG,
    # What Paseo starts.
    "claude": "@anthropic-ai/claude-code@2.1.355",
}
STORES = (".cline", ".pi", ".paseo", ".claude")
PASSED = (
    "PATH", "LANG", "TMPDIR", "TEMP", "TMP", "SystemRoot", "SystemDrive", "windir", "ComSpec",
    "PATHEXT", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "USERPROFILE",
    "USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "CLAUDE_CODE_GIT_BASH_PATH", "EDAMAME_CORE_SERVER",
    "EDAMAME_CORE_TARGET", "EDAMAME_SUPPORTED_AGENTS_INDEX",
)


def say(text: str) -> None:
    print(text, flush=True)


def environment() -> dict[str, str]:
    # Windows gives every name in capitals.
    passed = {name.upper() for name in PASSED}
    return {
        name: value
        for name, value in os.environ.items()
        if name.upper() in passed or name.startswith("FLEET_")
    }


def install(products: Path, agents: list[str], env: dict[str, str]) -> list[str]:
    """The directories of the CLIs, each package installed on its own."""
    npm = shutil.which("npm", path=env.get("PATH"))
    names = [*agents, "claude"] if "paseo" in agents else agents
    found = []
    for name in names:
        prefix = products / name
        bin_dir = prefix / "node_modules" / ".bin"
        if not bin_dir.is_dir():
            if npm is None:
                raise SystemExit("npm is not on PATH")
            prefix.mkdir(parents=True, exist_ok=True)
            say(f"installing {PACKAGES[name]}")
            subprocess.run(
                [npm, "install", "--prefix", str(prefix), "--no-audit", "--no-fund", PACKAGES[name]],
                env=env, check=True, stdout=subprocess.DEVNULL, timeout=900,
            )
        found.append(str(bin_dir))
    return found


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def ask_version(cli: str, env: dict[str, str]) -> tuple[bool, str]:
    answer = subprocess.run(
        [cli, "rpc", "get_core_version"], env=env, capture_output=True, text=True, timeout=30, check=False
    )
    return answer.returncode == 0, (answer.stdout + answer.stderr).strip()


def wait_for_daemon(cli: str, env: dict[str, str], limit: int = 90) -> str:
    deadline = time.monotonic() + limit
    while True:
        answered, text = ask_version(cli, env)
        if answered:
            return text
        if time.monotonic() > deadline:
            raise SystemExit(f"the daemon does not answer: {text[-600:]}")
        time.sleep(3)


def stop_daemon(posture: str, cli: str, env: dict[str, str]) -> None:
    """`stop` returns before the daemon has ended, and it writes until then."""
    subprocess.run([posture, "stop"], env=env, stdout=subprocess.DEVNULL, timeout=120, check=False)
    for _ in range(20):
        if not ask_version(cli, env)[0]:
            time.sleep(3)
            return
        time.sleep(2)
    say("the daemon still answers after `stop`")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--posture", required=True, help="the edamame_posture binary under test")
    parser.add_argument("--cli", required=True, help="the edamame_cli binary of the same build")
    parser.add_argument("--agents", default="cline,pi,paseo")
    parser.add_argument("--products", type=Path, help="where the npm packages are, or go (kept)")
    parser.add_argument("--this-account", action="store_true", help="Windows: the account is disposable")
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = parser.parse_args()
    agents = [name.strip() for name in args.agents.split(",") if name.strip()]
    if unknown := [name for name in agents if f".{name}" not in STORES[:3]]:
        parser.error(f"not driven here: {unknown}")
    posture, cli = (str(Path(path).resolve(strict=True)) for path in (args.posture, args.cli))

    if is_windows():
        if not args.this_account:
            parser.error("the daemon reads this account's profile: --this-account, on a disposable one")
        made = [Path.home() / store for store in (*STORES, ".edamame")]
    else:
        if os.geteuid() != 0:
            parser.error("capturing needs root")
        # Root's own home, whatever HOME says.
        made = [Path(os.path.expanduser("~root")) / ".edamame"]
    if there := [str(path) for path in made if path.exists()]:
        raise SystemExit(f"in use on this machine, and this run would change it: {there}")

    work = Path(tempfile.mkdtemp(prefix="agents-e2e-")).resolve()
    # Copies: the CLI writes a log for every call beside itself.
    (work / "bin").mkdir()
    posture, cli = (shutil.copy2(path, work / "bin") for path in (posture, cli))
    env = environment()
    if ask_version(cli, env)[0]:
        shutil.rmtree(work, ignore_errors=True)
        raise SystemExit("an EDAMAME app or daemon already answers on this machine: stop it first")

    if not is_windows():
        env["HOME"] = str(work / "home")
        (work / "home").mkdir()
    # The scratch projects and the drives' output go below it too.
    (work / "tmp").mkdir()
    env.update(dict.fromkeys(("TEMP", "TMP") if is_windows() else ("TMPDIR",), str(work / "tmp")))
    env.update(EDAMAME_CLI=cli, EDAMAME_POSTURE=posture, PYTHONDONTWRITEBYTECODE="1", PI_TELEMETRY="0")
    summary = work / "summary.md"
    stub = None
    started = False
    try:
        bins = install(args.products or work / "products", agents, env)
        env["PATH"] = os.pathsep.join([*bins, str(Path(cli).parent), env.get("PATH", "")])

        scenarios = work / "scenarios.json"
        scenarios.write_text(json.dumps(WORK_SCENARIOS), encoding="utf-8")
        port = free_port()
        stub = subprocess.Popen(
            [sys.executable, str(HERE / "stub_model.py"), "--port", str(port), "--scenarios",
             str(scenarios), "--ledger", str(work / "ledger.jsonl")],
            env=env,
        )
        model = f"http://127.0.0.1:{port}"
        env.setdefault("FLEET_STUB_MODEL_URL", model)

        say("starting the daemon")
        with (work / "daemon.log").open("wb") as out:
            subprocess.run(
                [posture, "background-start-disconnected", "--packet-capture", "--agentic-mode",
                 "analyze", "--agentic-provider", "ollama"],
                env={**env, "EDAMAME_LLM_BASE_URL": model, "EDAMAME_LLM_MODEL": "stub"},
                stdout=out, stderr=subprocess.STDOUT, check=True, timeout=180,
            )
        started = True
        say(f"daemon: {wait_for_daemon(cli, env)}")
        # The command of the work may connect to a private address.
        subprocess.run(
            [cli, "rpc", "set_filter", json.dumps({"filter": "All"})],
            env=env, check=True, stdout=subprocess.DEVNULL, timeout=60,
        )
        code = subprocess.run(
            [sys.executable, str(E2E / "run_fleet_monitoring.py"), "--agents", ",".join(agents),
             "--skip-divergence", "--skip-courier", "--skip-policy-scope"],
            env={
                **env, "FLEET_REQUIRED_AGENTS": ",".join(agents), "FLEET_POSTURE_BUILD": "local",
                "GITHUB_STEP_SUMMARY": str(summary),
            },
            cwd=E2E.parent.parent, timeout=3600,
        ).returncode
        if summary.is_file():
            say("\n" + summary.read_text(encoding="utf-8"))
        return code
    finally:
        if started:
            stop_daemon(posture, cli, env)
        if stub is not None:
            stub.kill()
            stub.wait(timeout=30)
        for path in made:
            shutil.rmtree(path, ignore_errors=True)
        if args.keep:
            say(f"kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
