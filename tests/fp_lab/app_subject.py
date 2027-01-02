#!/usr/bin/env python3
"""The FP lab's second subject: the desktop application with its helper.

The lab's first subject is the posture daemon, where capture, file events and
process facts come from one root process. In the application they come from
two: the application computes in the user's session, and the privileged helper
hands it what only a service may read. This file puts the packages customers
install on a throwaway machine, starts the application, and says whether the
helper stands behind it. The scenarios and the runner are the same
(run_fp_lab.py run --subject app). macOS and Windows only: the Linux
application has no helper, it is a window on the daemon the first subject
measures.

  up --version X.Y.Z --work DIR   fetch, verify, install, start, turn
                                  protection on, wait for the helper
  down                            end the application `up` started

`up` changes the machine it runs on, so it runs on a GitHub-hosted runner
alone and refuses any other machine. It never touches the kill switch, which a
new installation has off; the runner refuses to drive agents while the kill
switch would stop them (kill_switch_problem).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional

HERE = Path(__file__).resolve().parent

STORE = "https://edamame.s3.eu-west-1.amazonaws.com"
# System -> the package a customer downloads, which carries the application
# and the helper.
PACKAGES = {"Darwin": "macos/edamame-{version}.pkg", "Windows": "windows/edamame-{version}-setup.exe"}
# Who signs them: the name macOS shows, with the team, and the organization of
# the Windows certificate.
MAC_SIGNER = "Developer ID Installer: Edamame Technologies (WSL782B48J)"
WINDOWS_SIGNER = "EDAMAME TECHNOLOGIES SAS"
MAC_APP = Path("/Applications/EDAMAME Security.app")
RPC_PORT, HELPER_PORT = 40152, 40151

# The modes that stop no agent.
HARMLESS_MODES = ("off", "warn")
# A helper the application works with; an outdated one is not the pair under
# test.
HELPER_READY = ("Enabled", "EnabledFullDisk")


def log(text: str) -> None:
    print(text, flush=True)


# ── what the runner asks (pure) ─────────────────────────────────────────


def throwaway_machine(env: Mapping[str, str]) -> bool:
    """A machine that exists for this job alone. A self-hosted runner, a lab
    host and anybody's own computer are not."""
    return env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"


def kill_switch_problem(status: object, required: bool) -> Optional[str]:
    """Why agents must not be driven under this kill switch, or None. The lab's
    agents are real: a mode that stops them ends its cases, and one that locks
    them changes their files. `required`: a status that cannot be read is a
    problem too (a daemon or an edamame_cli from before 2.4.1 has none)."""
    if not isinstance(status, dict) or "policy_mode" not in status:
        return "the kill switch's modes cannot be read" if required else None
    # What is set and what is in force: a mode that is set comes into force
    # when protection does.
    on = {name: str(status.get(name)) for name in ("policy_mode", "attack_mode", "policy_effective", "attack_effective")}
    bad = [f"{name} {mode}" for name, mode in on.items() if mode not in HARMLESS_MODES]
    return f"the kill switch would stop the lab's agents ({', '.join(bad)}): off or warn only" if bad else None


def helper_problem(state: object, sync: object) -> Optional[str]:
    """Why this is not the application with its helper, or None."""
    if state not in HELPER_READY:
        return f"the helper is {state or 'not read'}: the application measures alone"
    if not isinstance(sync, dict):
        return "the helper's state against the application's cannot be read"
    behind = [name for name in ("capture_in_sync", "file_monitor_in_sync") if sync.get(name) is False]
    return f"the helper does not do what the application asked ({', '.join(behind)})" if behind else None


def not_measured(coverage: object) -> List[str]:
    """The sensors that do not run on this machine, for the run's summary: a
    quiet case says nothing about what they would have seen."""
    if not isinstance(coverage, dict) or not coverage.get("sensors"):
        return ["the sensors' state was not read"]
    return [f"{row.get('sensor')}: {row.get('state')}" + (f" ({row['detail']})" if row.get("detail") else "")
            for row in coverage["sensors"] if isinstance(row, dict) and row.get("state") != "running"]


def package_url(system: str, version: str) -> str:
    if system not in PACKAGES:
        raise ValueError(f"no application with a helper on {system}")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"the version is X.Y.Z, not {version!r}")
    return f"{STORE}/{PACKAGES[system].format(version=version)}"


def signed_by_us(system: str, said: str) -> bool:
    """Read from what the system says of a package's signature."""
    if system == "Darwin":
        return bool(re.search(r"^\s*Status: signed by a developer certificate issued by Apple", said, re.M)
                    and re.search(rf"^\s*1\. {re.escape(MAC_SIGNER)}\s*$", said, re.M))
    status, _, subject = said.strip().partition("|")
    return status == "Valid" and re.search(rf"(^|, ?)O=\"?{WINDOWS_SIGNER}\"?(,|$)", subject) is not None


# ── the machine ─────────────────────────────────────────────────────────


def run(argv: List[str], limit: int = 120, check: bool = True) -> str:
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace", timeout=limit)
    if check and done.returncode:
        raise RuntimeError(f"{argv[0]} ended with {done.returncode}: {done.stdout.strip()[-1500:]}")
    return done.stdout


def powershell(script: str, limit: int = 120, check: bool = True) -> str:
    return run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], limit, check)


def fetch(url: str, folder: Path) -> Path:
    """The package, checked against the digest published beside it."""
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / url.rsplit("/", 1)[1]
    for turn in range(1, 5):
        try:
            with urllib.request.urlopen(url + ".sha256", timeout=60) as answer:
                want = answer.read().decode("ascii", "replace").split()[0].lower()
            with urllib.request.urlopen(url, timeout=300) as answer, open(target, "wb") as out:
                digest = hashlib.sha256()
                while block := answer.read(1 << 20):
                    digest.update(block)
                    out.write(block)
            break
        except OSError as exc:
            if turn == 4:
                raise RuntimeError(f"{url} could not be fetched: {exc}") from exc
            time.sleep(10 * turn)
    if digest.hexdigest() != want:
        raise RuntimeError(f"{target.name} has sha256 {digest.hexdigest()}, not the published {want}")
    log(f"fetched {target.name}, sha256 {want}")
    return target


def verify(system: str, package: Path) -> None:
    if system == "Darwin":
        said = run(["pkgutil", "--check-signature", str(package)], check=False)
    else:
        said = powershell(f"$s = Get-AuthenticodeSignature -LiteralPath '{package}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\"")
    if not signed_by_us(system, said):
        raise RuntimeError(f"{package.name} is not signed as our packages are: {said.strip()[:600]}")
    log(f"{package.name} carries our signature")


def install(system: str, package: Path, work: Path) -> None:
    if system == "Darwin":
        run(["sudo", "-n", "installer", "-pkg", str(package), "-target", "/"], limit=900)
        # The package opens the application for the user at the console. That
        # one has no sign that this is a CI machine: ours takes its place.
        time.sleep(5)
        run(["pkill", "-f", f"^{re.escape(str(MAC_APP))}/Contents/MacOS/"], check=False)
    else:
        text = work / "install.log"
        started = subprocess.Popen([str(package), "/quiet", "/norestart", "/log", str(text)])
        try:
            code = started.wait(480)
        except subprocess.TimeoutExpired:
            started.kill()
            code = "still running after 480 s"
        if code not in (0, 3010):   # 3010: done, a restart is asked for
            tail = text.read_text(encoding="utf-8", errors="replace")[-3000:] if text.is_file() else "no log"
            raise RuntimeError(f"the installer ended with {code}: {tail}")
    log(f"installed {package.name}")


def program(system: str) -> Path:
    if system == "Darwin":
        name = run(["/usr/libexec/PlistBuddy", "-c", "Print :CFBundleExecutable", str(MAC_APP / "Contents/Info.plist")]).strip()
        return MAC_APP / "Contents" / "MacOS" / name
    place = powershell("(Get-AppxPackage -Name '*EDAMAME*' | Select-Object -First 1).InstallLocation").strip()
    if not place:
        raise RuntimeError("the application's package is not registered for this user")
    return Path(place) / "edamame.exe"


def listening(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_for(what: Callable[[], object], limit: int, step: float = 3.0) -> object:
    """The first true answer of `what`, or its last one."""
    end = time.time() + limit
    while True:
        value = what()
        if value or time.time() > end:
            return value
        time.sleep(step)


def start(system: str, work: Path) -> int:
    """The application, in this job's session and with its environment, which
    tells it that it runs in CI."""
    exe = program(system)
    env = {k: v for k, v in os.environ.items() if not re.search(r"KEY|TOKEN|SECRET|PIN$", k)}
    flags: Dict[str, object] = {"start_new_session": True}
    if system == "Windows":
        flags = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined]
    with open(work / "app.log", "ab") as out:
        app = subprocess.Popen([str(exe)], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out, **flags)  # type: ignore[call-overload]
    (work / "app.pid").write_text(str(app.pid), encoding="ascii")
    log(f"started {exe} as {app.pid}")
    return app.pid


def rpc(method: str, args: Optional[dict] = None, plain: bool = False) -> object:
    """An answer of the application, or None. `plain`: its answer is a text."""
    sys.path.insert(0, str(HERE.parent / "security" / "triggers"))
    import _edamame_cli  # noqa: PLC0415  (only `up` needs it)
    try:
        return _edamame_cli.cli_rpc(method, json.dumps(args) if args else None, timeout=60, plain=plain)
    except Exception as exc:  # noqa: BLE001  (not up yet)
        log(f"  {method}: {str(exc).strip()[-200:]}")
        return None


def up(version: str, work: Path) -> int:
    system = platform.system()
    if not throwaway_machine(os.environ):
        log("refused: this installs the application and its helper, and starts them. It runs on a GitHub-hosted runner "
            "alone, a machine that ends with the job. On a machine with the application already, use "
            "`run_fp_lab.py run --subject app`, which installs nothing.")
        return 2
    try:
        url = package_url(system, version)
    except ValueError as exc:
        log(f"refused: {exc}")
        return 2
    held = [port for port in (RPC_PORT, HELPER_PORT) if listening(port)]
    if held:
        log(f"refused: a program answers on port {held} already: the lab would read that one, not the application")
        return 2
    work = work.resolve()
    package = fetch(url, work)
    verify(system, package)
    install(system, package, work)
    if wait_for(lambda: not listening(RPC_PORT), 60) is not True:
        log(f"the application the installer opened still answers on port {RPC_PORT}")
        return 2
    start(system, work)
    core = wait_for(lambda: rpc("get_core_version", plain=True), 180, 5)
    log(f"the application answers: core {core}")
    if not str(core or "").startswith(version):
        log(f"the core that answers is {core}, not {version}")
        return 2
    answer = rpc("agentic_set_protection", {"enabled": True})
    if not (isinstance(answer, dict) and answer.get("success")):
        log(f"protection was not turned on: {answer}")
        return 2
    state = {"problem": "never read"}

    def ready() -> bool:
        state["problem"] = helper_problem(rpc("get_helper_state", plain=True), rpc("get_helper_sync_status")) or ""
        return not state["problem"]

    if not wait_for(ready, 300, 10):
        log(state["problem"])
        return 2
    log("the helper stands behind the application")
    return 0


def down(work: Path) -> int:
    """Ends the program `up` started; the helper ends with the machine."""
    if not throwaway_machine(os.environ):
        log("refused: not a throwaway machine")
        return 2
    note = work / "app.pid"
    if note.is_file():
        pid = int(note.read_text(encoding="ascii"))
        try:
            os.kill(pid, 15)
            log(f"ended {pid}")
        except OSError as exc:
            log(f"{pid} was gone: {exc}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="The application and its helper on a throwaway machine.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    one = sub.add_parser("up")
    one.add_argument("--version", required=True)
    one.add_argument("--work", required=True, type=Path)
    two = sub.add_parser("down")
    two.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    try:
        return up(args.version, args.work) if args.cmd == "up" else down(args.work)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        log(f"the application could not be put on this machine: {exc}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
