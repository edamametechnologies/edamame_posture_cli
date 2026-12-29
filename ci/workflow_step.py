#!/usr/bin/env python3
"""Runs one step of a workflow, from the workflow's own text.

  python3 ci/workflow_step.py WORKFLOW "STEP NAME" [--set 'EXPRESSION=VALUE']...
      [--containing TEXT]   of the steps of that name, the one whose script has TEXT

A publishing step written in a workflow runs nowhere before the release it
publishes. The rehearsals run it here, against ci/s3_stand_in.py: what is
tested is the step as committed, not a copy of it. The caller's environment
stands for the step's `env:`; a variable the step's `env:` names and the
caller does not set fails the run, as do a `${{ }}` in the script that --set
does not give, a step that is not there, and one that is there twice.
The other way round too: a variable the script names, or a credential, that
the caller has and no `env:` of the step, its job or the workflow gives is
taken away, so that the step fails here as it would in the run.
Nothing is published from here: a step that is given a credential, or that names
aws or deb-s3, runs only with the test values and the proxy of ci/s3_stand_in.py
(and GH_TOKEN=none), whatever the shell it is started from holds.
The shell is the one GitHub starts: `shell: bash` is bash -eo pipefail, no
`shell:` is bash -e (Linux and macOS). Needs PyYAML.
"""

import argparse
import os
import re
import subprocess
import sys

import yaml

import s3_stand_in

# Read by a tool, whether or not the script names them.
CREDENTIALS = {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "GH_TOKEN", "GITHUB_TOKEN"}
# Every step has these from the runner.
RUNNER = re.compile(r"(GITHUB|RUNNER)_|(CI|HOME|PATH|TMPDIR|USER|SHELL)$")


def real_thing(env, named):
    """What in `env` could reach the real services, or None."""
    test_values = {"AWS_ACCESS_KEY_ID": s3_stand_in.ACCESS_KEY, "AWS_SECRET_ACCESS_KEY": s3_stand_in.SECRET_KEY,
                   "GH_TOKEN": "none", "GITHUB_TOKEN": "none"}
    for name, value in test_values.items():
        if env.get(name, value) != value:
            return f"{name} is not the test value"
    if named & {"aws", "deb"} or "AWS_ACCESS_KEY_ID" in env:
        proxy = f"http://127.0.0.1:{env.get('S3_STAND_IN_PORT')}"
        if any(env.get(name) != proxy for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")):
            return "the proxy of ci/s3_stand_in.py is not set"
    return None


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("workflow")
    parser.add_argument("step")
    parser.add_argument("--set", action="append", default=[], metavar="EXPRESSION=VALUE")
    parser.add_argument("--containing", default="", metavar="TEXT")
    args = parser.parse_args(argv)
    with open(args.workflow, encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    steps = [(s, job) for job in workflow["jobs"].values() for s in job.get("steps", []) if s.get("name") == args.step]
    steps = [(s, job) for s, job in steps if args.containing in s.get("run", "")]
    if len(steps) != 1:
        sys.exit(f"workflow_step: {args.workflow} has {len(steps)} steps named {args.step!r}")
    step, job = steps[0]
    missing = [name for name in step.get("env", {}) if name not in os.environ]
    if missing:
        sys.exit(f"workflow_step: the step's env is not given: {' '.join(missing)}")
    given = dict(s.partition("=")[::2] for s in args.set)

    def value(m):
        if m.group(1) not in given:
            sys.exit(f"workflow_step: no value for ${{{{ {m.group(1)} }}}}")
        return given[m.group(1)]

    script = re.sub(r"\$\{\{\s*(.*?)\s*\}\}", value, step["run"])
    declared = {name for part in (workflow, job, step) for name in part.get("env") or {}}
    named = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", script))
    undeclared = {n for n in named if not RUNNER.match(n)} | CREDENTIALS
    env = {k: v for k, v in os.environ.items() if k in declared or k not in undeclared}
    real = real_thing(env, named)
    if real:
        sys.exit(f"workflow_step: {real}: the step is not run")
    shells = {None: ["bash", "-e"], "bash": ["bash", "--noprofile", "--norc", "-eo", "pipefail"]}
    if step.get("shell") not in shells:
        sys.exit(f"workflow_step: the shell {step['shell']!r} is not one this runs")
    return subprocess.run([*shells[step.get("shell")], "-c", script], env=env).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
