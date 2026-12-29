#!/usr/bin/env python3
"""Compare the options the release steps give the GitHub CLI with the real gh.

The offline tests of the release steps put a stand-in for gh first on PATH,
which takes whatever it is given: an option gh does not have, or a field
`--json` does not know, is then found by the first real release. This reads
every `gh ...` command in the workflows, the shell scripts and the PowerShell
scripts of the repository, and asks the installed gh (its help, and its list
of `--json` fields; no request to GitHub) whether it knows them.

What it does not tell: whether the values are right, or what GitHub answers.
The scripts of tests are left out: they hold the words of a gh command that
nothing runs.

Usage: python3 ci/gh_options_check.py [FILE...]
       (default: the tracked workflows, .sh and .ps1 files, tests left out)
Exit 0: gh knows them all. 1: it does not. 2: no gh, or no command found.
"""

import functools
import os
import re
import subprocess
import sys

START = re.compile(r"(?<![\w./$-])gh (?=[a-z])")
WORD = re.compile(r"[a-z][a-z-]*\Z")
TEST = re.compile(r"(^|[/_])tests?/|(^|/)test_[^/]*\.sh$|_tests?\.(sh|ps1)$|\.test\.sh$")
FLAG = re.compile(r"(--[a-z][a-z0-9-]*|-[A-Za-z])(=.*)?\Z", re.S)


def gh(*args):
    # A token that is none: gh asks for a sign-in before it reads the options.
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SYSTEMROOT", "PATHEXT")}
    env.update(GH_TOKEN="none", GH_REPO="owner/name", NO_COLOR="1", GH_NO_UPDATE_NOTIFIER="1")
    try:
        result = subprocess.run(["gh", *args], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    except OSError:
        return ""
    return result.stdout + result.stderr


@functools.lru_cache(maxsize=None)
def subcommands(group):
    return set(re.findall(r"^  ([a-z][a-z-]*):", gh(group, "--help"), re.M))


@functools.lru_cache(maxsize=None)
def options(command):
    found = set()
    for short, long in re.findall(r"^\s+(?:(-\w), )?(--[a-z][a-z0-9-]*)", gh(*command, "--help"), re.M):
        found.update(name for name in (short, long) if name)
    return found | {"--help"}


@functools.lru_cache(maxsize=None)
def json_fields(command):
    return set(re.findall(r"^  (\w+)$", gh(*command, "--json"), re.M))


def commands(text):
    """(line number, text) of the lines without the comments, continued ones
    (a backslash, or PowerShell's backtick) joined."""
    start, held = 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        if not held:
            start = number
        if re.search(r"(\\|\s`)$", line):
            held += line[:-1] + " "
            continue
        held += line
        if not held.lstrip().startswith("#"):
            yield start, held
        held = ""


def words(text):
    """The words of the command `text` starts with: up to the end of the
    line, or an unquoted | ; & ) < > that ends it. A quoted part stays in
    its word, whatever it holds."""
    found, word, quote, depth = [], "", "", 0
    for i, char in enumerate(text):
        if quote:
            word += char
            if char == quote and text[i - 1] != "\\":
                quote = ""
            continue
        if char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and char in "|;&<>":
            break
        if char.isspace() and depth == 0:
            if word:
                found.append(word)
            word = ""
        else:
            word += char
    return found + ([word] if word else [])


def problems(text):
    """(line number, message) for what gh does not know; and how many
    commands were read."""
    found, read = [], 0
    for number, line in commands(text):
        for start in START.finditer(line):
            part = words(line[start.end():])
            if not part or not WORD.match(part[0]):
                continue
            flags = [m for m in map(FLAG.match, part[1:]) if m]
            command = (part[0],)
            if part[0] != "api":
                if len(part) < 2 or not flags:
                    continue
                if part[1] not in subcommands(part[0]):
                    found.append((number, f"gh {part[0]} {part[1]}: no such command"))
                    continue
                command = (part[0], part[1])
            read += 1
            for flag in flags:
                if flag.group(1) not in options(command):
                    found.append((number, f"gh {' '.join(command)}: no option {flag.group(1)}"))
            for flag, value in zip(part, part[1:]):
                if flag == "--json" and re.match(r"[\"']?\w+(,\w+)*[\"']?\Z", value):
                    for field in value.strip("\"'").split(","):
                        if field not in json_fields(command):
                            found.append((number, f"gh {' '.join(command)} --json: no field {field}"))
    return found, read


def main(paths):
    if "--json" not in gh("release", "view", "--help"):
        print("gh_options_check: no gh to ask", file=sys.stderr)
        return 2
    if not paths:
        listed = subprocess.run(["git", "ls-files", ".github/workflows", "*.sh", "*.ps1"],
                                capture_output=True, text=True, check=True).stdout.split("\n")
        paths = [p for p in listed if p.endswith((".yml", ".yaml", ".sh", ".ps1")) and not TEST.search(p)]
    total, wrong = 0, 0
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as handle:
            found, read = problems(handle.read())
        total += read
        wrong += len(found)
        for number, message in found:
            print(f"{path}:{number}: {message}")
    print(f"{total} gh command(s) read, {wrong} thing(s) gh does not know ({gh('--version').splitlines()[0]})")
    if not total:
        return 2
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
