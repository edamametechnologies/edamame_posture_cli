#!/usr/bin/env python3
"""Redact well-known secret patterns from files in place, or from stdin.

Used from workflow `Sanitize logs` steps before uploading artifacts, and from
the log dump steps before printing.

It masks EDAMAME, LLM and GitHub keys, Hub PINs, `Authorization` and API key
header values, a URL's password, secret-named assignments and options, and the
password options of a few clients (mysql, curl, sshpass, redis-cli), which are
read only near the client's name: on its line or within the few lines after it,
as an argument list printed one argument per line puts the program a few lines
above its options.

It masks known shapes only. A value never runs past a quote, so a JSON document
stays a JSON document, and a value already masked is left as it is (running
twice changes nothing).

Usage::

    sanitize_logs.py FILE_OR_DIR...   # rewrite each text file in place
    sanitize_logs.py -                # filter stdin to stdout

A directory is walked. A file that holds a NUL byte in its first 8 KiB (a crash
dump, an archive) is not text and is left alone, unless it is UTF-16 text with
its byte-order mark (what Windows PowerShell 5's `Out-File` and `>` write),
which is read, redacted and written back as UTF-16. Bytes that are not UTF-8
survive as they were. A whole file is read at once: the multi-line shapes (an
argv printed one argument per line) need the text around a line.

A file the sanitizer must rewrite and cannot (not writable: a log copied as
root), a file it cannot read and a directory it cannot list are errors: each is
named on stderr as a GitHub Actions `::error::` annotation and the exit status
is 1, so the step fails instead of uploading them as they were.

A symbolic link inside a walked directory is never followed: one whose target
lies in the same tree is skipped (the target is rewritten as itself), and one
that leads out of the tree is an error (its target is not rewritten, and an
upload that follows links would publish it as it is). A file is opened without
following a link (`O_NOFOLLOW` where the OS has it), so a file replaced by a
link after the walk is refused, not written through. A path given on the
command line is taken as named, links included.

Tests::

    python3 -m unittest discover -s tests/common -p 'test_*.py'
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

REDACTED = "[REDACTED]"

# A secret value: runs to whitespace, a quote, a JSON escape or a separator,
# so a value inside a JSON string never swallows its closing quote; never a
# value already masked, and never a JSON object or array (`"authorization":
# {...}` keeps its document whole).
VALUE = r"""(?!\[REDACTED\]|[{\[])[^\s"'`,;&)\]}<>\\]+"""

# An argument boundary: whitespace, or the quote / bracket / comma of an argv
# printed as a list (`["mysql", "-pS3CRET"]`), or the start of the line.
ARG_START = r"""(?:^|(?<=[\s"'\[,=]))"""

# Between an option and its value: spaces, `=`, or the `", "` of an argv
# printed as a list; then the value's own opening quote, if any.
OPT_SEP = r"""(?:\s+|=|["']\s*,\s*["'])["']?"""

# Secret-named environment assignments (`PGPASSWORD=`, `MYSQL_PWD=`,
# `GITHUB_TOKEN=`, `AWS_SECRET_ACCESS_KEY=`): upper case, as an environment
# writes them. `PWD` and `OLDPWD` are working directories.
SECRET_ENV_NAME = (
    r"[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|_PWD|SECRET|TOKEN|API_KEY|APIKEY|"
    r"ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)"
)

# Names ending in `PASS` (`SSHPASS=`, `DB_PASS=`) are secrets too, but a test
# harness's counters end so as well (`SCENARIOS_PASS=12`, `ALL_PASS=true`):
# their value is masked unless it is a number or a boolean word.
SECRET_PASS_NAME = r"[A-Z][A-Z0-9_]*PASS"
COUNT_OR_FLAG = r"""(?:\d+|true|false|yes|no)(?![^\s"'`,;&)\]}<>\\])"""

# (pattern, replacement), applied to the whole text in this order.
PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # A Hub PIN (`PIN=1234`).
    (re.compile(r"PIN[=: ][0-9]+"), REDACTED),
    # EDAMAME Portal keys; Anthropic and OpenAI keys.
    (re.compile(r"\b(?:edm|edak)_[A-Za-z0-9_\-]{8,}"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"), REDACTED),
    # GitHub tokens: classic, OAuth, user-to-server, server, refresh, and
    # fine-grained PATs.
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    # A URL's password (`scheme://user:SECRET@host`); the user stays.
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s/:@\"'`]+):(?!\[REDACTED\])[^\s/@\"'`]+@"),
        r"\1:" + REDACTED + "@",
    ),
    # An Authorization / Proxy-Authorization value, whatever the scheme; the
    # scheme stays.
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?"
            r"(?:(?:basic|bearer|token|digest|negotiate|ntlm)\s+)?)"
            # Not the scheme of a value already masked.
            r"(?!(?:basic|bearer|token|digest|negotiate|ntlm)\s+\[REDACTED\])" + VALUE
        ),
        r"\1" + REDACTED,
    ),
    # `Bearer <token>` elsewhere (a header split over two arguments).
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/\-]{12,}=*"), r"\1" + REDACTED),
    # Other credential headers (`X-Api-Key: ...`, `X-Auth-Token: ...`).
    (
        re.compile(r"(?i)\b((?:x-)?(?:api-key|auth-token|access-token)\s*:\s*)" + VALUE),
        r"\1" + REDACTED,
    ),
    # `api_key=...`, `token=...`, `access_token=...` (query strings, logs).
    (
        re.compile(r"(?i)\b([A-Za-z0-9_\-]*(?:api[_\-]?key|token)=[\"']?)" + VALUE),
        r"\1" + REDACTED,
    ),
    # Secret-named environment assignments.
    (
        re.compile(r"(?<![A-Za-z0-9_])(" + SECRET_ENV_NAME + r"=[\"']?)" + VALUE),
        r"\1" + REDACTED,
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])(" + SECRET_PASS_NAME + r"=[\"']?)(?!" + COUNT_OR_FLAG + r")" + VALUE
        ),
        r"\1" + REDACTED,
    ),
    # `--password=...`, `--password ...`, `--token ...`, also as two list
    # elements (`"--password", "..."`).
    (
        re.compile(
            r"(?i)(--(?:password|passwd|pass|token|secret|api-key|apikey|access-token)"
            + OPT_SEP
            + r")(?!-)"
            + VALUE
        ),
        r"\1" + REDACTED,
    ),
]

# How many lines after a client's name its options are still read.
CLIENT_WINDOW = 10

# (client, rules): the credential a client takes under an option whose name
# does not say so, masked on the client's line and the CLIENT_WINDOW after.
CLIENT_PATTERNS: list[tuple[re.Pattern[str], list[tuple[re.Pattern[str], str]]]] = [
    (
        # mysql / mariadb clients: `-pSECRET` (attached; `-p` alone prompts).
        re.compile(
            r"\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|"
            r"mysqlpump|mysqlsh|mariadb|mariadb-dump|mariadb-admin)\b"
        ),
        [(re.compile(ARG_START + r"-p" + VALUE), "-p" + REDACTED)],
    ),
    (
        # curl: `-u user:SECRET`, `--user user:SECRET`, `-U` / `--proxy-user`.
        re.compile(r"\bcurl\b"),
        [
            (
                re.compile(
                    ARG_START
                    + r"((?:-u|-U|--user|--proxy-user)(?:"
                    + OPT_SEP
                    + r")?[^\s:\"',\]]+):"
                    + VALUE
                ),
                r"\1:" + REDACTED,
            )
        ],
    ),
    (
        # sshpass: `-p SECRET`, `-pSECRET`.
        re.compile(r"\bsshpass\b"),
        [(re.compile(ARG_START + r"(-p(?:" + OPT_SEP + r")?)(?!-)" + VALUE), r"\1" + REDACTED)],
    ),
    (
        # redis-cli: `-a SECRET` (`--pass` is an option above).
        re.compile(r"\bredis-cli\b"),
        [(re.compile(ARG_START + r"(-a" + OPT_SEP + r")(?!-)" + VALUE), r"\1" + REDACTED)],
    ),
]


def _redact_near_clients(text: str) -> str:
    lines = text.split("\n")
    last_seen: dict[int, int] = {}
    for index, line in enumerate(lines):
        for client_index, (client, rules) in enumerate(CLIENT_PATTERNS):
            if client.search(line):
                last_seen[client_index] = index
            seen = last_seen.get(client_index)
            if seen is None or index - seen > CLIENT_WINDOW:
                continue
            for pattern, replacement in rules:
                line = pattern.sub(replacement, line)
        lines[index] = line
    return "\n".join(lines)


def redact(text: str) -> str:
    """`text` with every known secret shape masked."""
    out = text
    for pattern, replacement in PATTERNS:
        out = pattern.sub(replacement, out)
    return _redact_near_clients(out)


# The earlier name, for any caller that imported it.
_redact = redact


UTF16_BOMS = ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def _encoding_of(head: bytes) -> str | None:
    """How a file whose first bytes are `head` is read: `utf-8` (text, any
    bytes surviving), a UTF-16 codec (text with its byte-order mark), or
    None (binary: a NUL byte and no UTF-16 mark)."""
    if b"\0" not in head:
        return "utf-8"
    for bom, codec in UTF16_BOMS:
        if head.startswith(bom):
            # Whole code units, less the last one: the head may cut a
            # surrogate pair.
            body = head[len(bom):]
            body = body[: max(0, len(body) - len(body) % 2 - 2)]
            try:
                body.decode(codec)
            except UnicodeDecodeError:
                return None
            return codec
    return None


class SanitizeError(Exception):
    """A file the sanitizer could not read or rewrite."""


# Opening a file never follows a link (POSIX); Windows has no such flag, and
# the walk's own link checks stand alone there.
_NO_FOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)


def _read_no_follow(path: Path) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | _NO_FOLLOW), "rb") as handle:
        return handle.read()


def _write_no_follow(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_TRUNC | _NO_FOLLOW), "wb") as handle:
        handle.write(data)


def sanitize_file(path: Path) -> bool:
    """Rewrite `path` redacted when it is a text file; True when it changed.

    Raises SanitizeError when the file cannot be read, holds a secret shape
    and cannot be written, or is a symbolic link (never followed)."""
    if path.is_symlink():
        raise SanitizeError(f"{path} is a symbolic link: not followed")
    if not path.is_file():
        return False
    try:
        raw = _read_no_follow(path)
    except OSError as exc:
        raise SanitizeError(f"unable to read {path}: {exc}") from exc
    codec = _encoding_of(raw[:8192])
    if codec is None:
        return False
    if codec == "utf-8":
        data = raw.decode("utf-8", errors="surrogateescape")
    else:
        bom = raw[:2]
        try:
            data = raw[2:].decode(codec)
        except UnicodeDecodeError:
            return False
    redacted = redact(data)
    if redacted == data:
        return False
    if codec == "utf-8":
        out = redacted.encode("utf-8", errors="surrogateescape")
    else:
        out = bom + redacted.encode(codec)
    try:
        _write_no_follow(path, out)
    except OSError as exc:
        raise SanitizeError(f"unable to write {path}: {exc}") from exc
    return True


def _within(path: str, tree: str) -> bool:
    return path == tree or path.startswith(tree.rstrip(os.sep) + os.sep)


def _paths(raw: str, unreadable: list[OSError], escaping: list[Path]):
    """The files under `raw` (itself when it is not a directory: a path given
    on the command line is taken as named). A directory that cannot be
    listed is appended to `unreadable`: its files would otherwise go up
    unread. A link in the tree is never followed: one whose target lies in
    the tree is skipped (the walk reaches the target itself), one that leads
    out of it is appended to `escaping`."""
    path = Path(raw)
    if not path.is_dir():
        yield Path(os.path.realpath(path)) if path.is_symlink() else path
        return
    tree = os.path.realpath(path)
    for root, dirs, files in os.walk(path, onerror=unreadable.append):
        for name in sorted(dirs + files):
            entry = Path(root) / name
            if entry.is_symlink() and not _within(os.path.realpath(entry), tree):
                escaping.append(entry)
        for name in sorted(files):
            entry = Path(root) / name
            if not entry.is_symlink():
                yield entry


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        return 0
    if argv[1:] == ["-"]:
        data = sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape")
        sys.stdout.buffer.write(redact(data).encode("utf-8", errors="surrogateescape"))
        sys.stdout.buffer.flush()
        return 0
    failed = 0
    for raw in argv[1:]:
        unreadable: list[OSError] = []
        escaping: list[Path] = []
        for path in _paths(raw, unreadable, escaping):
            try:
                sanitize_file(path)
            except SanitizeError as exc:
                failed += 1
                print(f"::error file={path}::sanitize_logs: {exc}", file=sys.stderr)
        for exc in unreadable:
            failed += 1
            print(
                f"::error file={exc.filename}::sanitize_logs: unable to list {exc.filename}: {exc}",
                file=sys.stderr,
            )
        for link in escaping:
            failed += 1
            print(
                f"::error file={link}::sanitize_logs: {link} is a symbolic link out of the "
                "tree: its target is not rewritten, and an upload that follows it would "
                "publish it as it is",
                file=sys.stderr,
            )
    if failed:
        print(
            f"sanitize_logs: {failed} file(s) could not be sanitized; they must not be uploaded as they are",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
