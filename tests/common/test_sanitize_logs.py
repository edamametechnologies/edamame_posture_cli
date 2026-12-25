#!/usr/bin/env python3
"""Tests for `sanitize_logs.py`, the redaction the CI runs over the logs and
results it uploads or prints. Every secret here is an obvious fake.

Run with::

    python3 -m unittest discover -s tests/common -p 'test_*.py'
    python3 tests/common/test_sanitize_logs.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import sanitize_logs  # noqa: E402
from sanitize_logs import REDACTED, redact  # noqa: E402

FAKE = "S3CRET-FAKE"
GHP = "ghp_" + "FAKE" * 9  # 36 characters after the prefix
PAT = "github_pat_" + "FAKE_" * 8


class CredentialShapes(unittest.TestCase):
    """Each credential shape in plain text, in a list printed one item per
    line, and in JSON."""

    def assert_masked(self, text: str, *, keeps: tuple[str, ...] = ()) -> str:
        out = redact(text)
        self.assertNotIn(FAKE, out, out)
        self.assertNotIn("ghp_FAKE", out, out)
        self.assertNotIn("github_pat_FAKE", out, out)
        for kept in keeps:
            self.assertIn(kept, out, out)
        return out

    def test_url_userinfo_keeps_the_user(self):
        out = self.assert_masked(
            f"git fetch https://x-access-token:{FAKE}@github.com/o/r.git",
            keeps=("https://x-access-token:", "@github.com/o/r.git"),
        )
        self.assertIn(f"x-access-token:{REDACTED}@github.com", out)

    def test_github_tokens(self):
        self.assert_masked(f"git push https://{GHP}@github.com/o/r", keeps=("git push",))
        self.assert_masked(f"export GH_TOKEN={GHP}")
        self.assert_masked(f'"cmd": ["gh", "auth", "login", "--with-token", "{PAT}"]')
        for prefix in ("gho_", "ghu_", "ghs_", "ghr_"):
            self.assertNotIn(prefix + "FAKE", redact(prefix + "FAKE" * 9))

    def test_mysql_attached_password(self):
        self.assert_masked(f"mysql -h db -uadmin -p{FAKE} prod", keeps=("mysql -h db -uadmin -p",))
        self.assert_masked(f"/usr/bin/mariadb -p{FAKE} prod", keeps=("mariadb",))
        # A list printed with `Debug`.
        self.assert_masked(
            f'cmd: ["mysqldump", "-uadmin", "-p{FAKE}", "prod"], cwd: Some("/srv")',
            keeps=('"mysqldump"', '"-uadmin"', '"prod"'),
        )

    def test_mysql_password_in_a_pretty_printed_argv(self):
        doc = json.dumps({"cmd": ["mysql", "-h", "db", f"-p{FAKE}", "prod"]}, indent=2)
        out = self.assert_masked(doc)
        self.assertEqual(json.loads(out)["cmd"][3], "-p" + REDACTED)

    def test_dash_p_away_from_a_mysql_client_stays(self):
        for text in ("ssh -p2222 host", "cp -pr a b", "mkdir -p /tmp/x"):
            self.assertEqual(redact(text), text)

    def test_curl_user_password(self):
        out = self.assert_masked(
            f"curl -u admin:{FAKE} https://x.example/api", keeps=("curl -u admin:",)
        )
        self.assertIn(f"admin:{REDACTED}", out)
        self.assert_masked(f'curl --user "admin:{FAKE}" https://x.example')
        self.assert_masked(f"curl --user=admin:{FAKE} https://x.example")
        self.assert_masked(f'cmd: ["curl", "-u", "admin:{FAKE}", "https://x.example"]')

    def test_curl_user_without_a_password_stays(self):
        text = "curl -u admin https://x.example"
        self.assertEqual(redact(text), text)

    def test_sshpass(self):
        self.assert_masked(f"sshpass -p {FAKE} ssh admin@host", keeps=("sshpass -p", "ssh admin@host"))
        self.assert_masked(f"sshpass -p{FAKE} scp f host:")
        self.assert_masked(f'["sshpass", "-p", "{FAKE}", "ssh", "host"]')
        self.assert_masked(f"SSHPASS={FAKE} sshpass -e ssh host")

    def test_redis_cli(self):
        self.assert_masked(f"redis-cli -h cache -a {FAKE} ping", keeps=("redis-cli -h cache -a",))

    def test_authorization_headers(self):
        out = self.assert_masked(
            f'curl -H "Authorization: Basic {FAKE}" https://x.example',
            keeps=("Authorization: Basic",),
        )
        self.assertIn(f"Authorization: Basic {REDACTED}", out)
        self.assert_masked(
            f'curl -H "Authorization: Bearer {FAKE}-0123456789" https://x.example',
            keeps=("Authorization: Bearer",),
        )
        self.assert_masked(f'{{"authorization": "Bearer {FAKE}-0123456789"}}')
        self.assert_masked(f"Proxy-Authorization: Negotiate {FAKE}")
        self.assert_masked(f'["curl", "-H", "X-Api-Key: {FAKE}", "https://x.example"]')

    def test_secret_assignments(self):
        for name in ("PGPASSWORD", "MYSQL_PWD", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NPM_TOKEN"):
            out = self.assert_masked(f"{name}={FAKE} tool --run", keeps=(f"{name}=", "tool --run"))
            self.assertIn(f"{name}={REDACTED}", out)
        self.assert_masked(f"env PGPASSWORD='{FAKE}' psql -h db")
        self.assert_masked(f'parent_script_path: Some("PGPASSWORD={FAKE} psql -h db")')

    def test_working_directory_assignments_stay(self):
        for text in ("PWD=/home/runner/work", "OLDPWD=/tmp", "PGPASSFILE=/etc/pgpass"):
            self.assertEqual(redact(text), text)

    def test_password_options(self):
        self.assert_masked(f"tool --password={FAKE} --user admin", keeps=("--password=", "--user admin"))
        self.assert_masked(f"tool --password {FAKE}")
        self.assert_masked(f'["tool", "--password", "{FAKE}"]')
        self.assert_masked(f"tool --token '{FAKE}'")

    def test_existing_shapes_still_masked(self):
        self.assertNotIn("123456", redact("PIN=123456"))
        self.assertNotIn("654321", redact("Hub PIN 654321"))
        self.assertNotIn("edm_live_FAKEFAKE", redact("key edm_live_FAKEFAKE1234"))
        self.assertNotIn("sk-FAKE", redact("OPENAI_KEY sk-" + "FAKE" * 6))
        self.assertNotIn(FAKE, redact(f"https://x.example/?api_key={FAKE}&x=1"))
        self.assertNotIn(FAKE, redact(f"https://x.example/?token={FAKE}"))

    def test_json_documents_stay_json(self):
        doc = {
            "description": f"agent ran `mysql -uadmin -p{FAKE} prod`",
            "parent_script_path": f"curl -u admin:{FAKE} https://x.example",
            "url": f"https://user:{FAKE}@example.com/x?token={FAKE}",
            "env": [f"PGPASSWORD={FAKE}", f"GH_TOKEN={GHP}"],
            "count": 3,
        }
        for text in (json.dumps(doc), json.dumps(doc, indent=2)):
            out = redact(text)
            self.assertNotIn(FAKE, out)
            self.assertNotIn("ghp_FAKE", out)
            parsed = json.loads(out)
            self.assertEqual(parsed["count"], 3)
            self.assertTrue(parsed["parent_script_path"].startswith("curl -u admin:"))

    def test_ordinary_text_stays(self):
        for text in (
            "Suspicious parent process path: /tmp/build/run.sh",
            "Sensitive file create detected: /home/runner/.ssh/id_ed25519 [ssh]",
            "token_exfiltration HIGH: Anomalous outbound session with credential file access",
            "the authorization header was absent",
            "curl https://x.example/api -o out.json",
            "mysql -h db -u admin -p prod",
            "git clone https://github.com/o/r.git",
            "Bearer tokens are rotated hourly",
            '{"check": "credential_harvest", "severity": "HIGH"}',
        ):
            self.assertEqual(redact(text), text)

    def test_pass_named_assignments(self):
        for name in ("SSHPASS", "DB_PASS", "REDIS_PASS"):
            out = self.assert_masked(f"{name}={FAKE} tool", keeps=(f"{name}=", " tool"))
            self.assertIn(f"{name}={REDACTED}", out)
        # A harness's counters and flags end in PASS too.
        for text in ("SCENARIOS_PASS=12", "ALL_PASS=true", "BASELINE_PASS=no", "LINEAGE_PASS=0"):
            self.assertEqual(redact(text), text)

    def test_an_authorization_object_keeps_its_document(self):
        doc = json.dumps({"authorization": {"scheme": "none"}, "headers": ["a"]})
        self.assertEqual(redact(doc), doc)
        doc = json.dumps({"authorization": ["Bearer", "x"]})
        self.assertEqual(json.loads(redact(doc)), {"authorization": ["Bearer", "x"]})

    def test_twice_is_once(self):
        text = (
            f"mysql -p{FAKE}; curl -u a:{FAKE}; sshpass -p {FAKE} ssh h; "
            f"Authorization: Bearer {FAKE}-0123456789; PGPASSWORD={FAKE}; "
            f"https://u:{FAKE}@h/; --password {FAKE}"
        )
        once = redact(text)
        self.assertNotIn(FAKE, once)
        self.assertEqual(redact(once), once)


class Files(unittest.TestCase):
    def setUp(self):
        # Under the repository, not OS temp (as the other harness tests).
        base = HERE.parent.parent / "tests_temp"
        base.mkdir(exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix="sanitize_logs_", dir=base))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_a_directory_is_walked_and_extensionless_logs_are_rewritten(self):
        logs = self.dir / "daemon-logs"
        logs.mkdir()
        log = logs / "edamame_posture_4242.2026-12-20"
        log.write_text(f"DEBUG cmd: [\"mysql\", \"-p{FAKE}\"]\n", encoding="utf-8")
        results = self.dir / "results.json"
        results.write_text(json.dumps({"x": f"https://u:{FAKE}@h/"}), encoding="utf-8")
        sanitize_logs.main(["sanitize_logs.py", str(self.dir)])
        self.assertNotIn(FAKE, log.read_text(encoding="utf-8"))
        self.assertNotIn(FAKE, results.read_text(encoding="utf-8"))
        json.loads(results.read_text(encoding="utf-8"))

    def test_a_binary_file_is_left_alone(self):
        dump = self.dir / "edamame_posture.dmp"
        payload = b"MDMP\0\0" + f"PGPASSWORD={FAKE}".encode() + bytes(range(256))
        dump.write_bytes(payload)
        sanitize_logs.main(["sanitize_logs.py", str(dump)])
        self.assertEqual(dump.read_bytes(), payload)

    def test_bytes_that_are_not_utf8_survive(self):
        log = self.dir / "mixed.log"
        log.write_bytes(b"\xff\xfe latin \xe9 " + f"GH_TOKEN={GHP}\n".encode())
        sanitize_logs.main(["sanitize_logs.py", str(log)])
        data = log.read_bytes()
        self.assertTrue(data.startswith(b"\xff\xfe latin \xe9 "))
        self.assertNotIn(b"ghp_FAKE", data)

    def test_utf16_text_with_its_mark_is_redacted_in_utf16(self):
        log = self.dir / "transcript.txt"
        text = f"PS> mysql -uadmin -p{FAKE} prod\r\n"
        log.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
        self.assertEqual(sanitize_logs.main(["sanitize_logs.py", str(log)]), 0)
        data = log.read_bytes()
        self.assertTrue(data.startswith(b"\xff\xfe"))
        decoded = data[2:].decode("utf-16-le")
        self.assertNotIn(FAKE, decoded)
        self.assertIn("mysql -uadmin -p" + REDACTED, decoded)

    def _run(self, *paths: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(HERE / "sanitize_logs.py"), *map(str, paths)],
            capture_output=True,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_a_read_only_file_with_a_secret_fails_the_run(self):
        # A log copied as root (`sudo cp -a`) and left
        # read-only to the runner's user. Uploading it as it is would publish
        # the secret, so the run fails and names it.
        logs = self.dir / "daemon-logs"
        logs.mkdir()
        log = logs / "edamame_posture_4242.2026-12-20"
        log.write_text(f"DEBUG cmd: mysql -p{FAKE} prod\n", encoding="utf-8")
        clean = logs / "edamame_posture_4243.2026-12-20"
        clean.write_text("INFO nothing secret here\n", encoding="utf-8")
        log.chmod(0o444)
        clean.chmod(0o444)
        try:
            proc = self._run(self.dir)
        finally:
            log.chmod(0o644)
            clean.chmod(0o644)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        stderr = proc.stderr.decode()
        self.assertIn(f"::error file={log}::", stderr)
        # A read-only file with nothing to mask is no error.
        self.assertNotIn(str(clean), stderr)
        self.assertIn(FAKE, log.read_text(encoding="utf-8"))

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_an_unreadable_file_or_directory_fails_the_run(self):
        log = self.dir / "edamame_posture_4242.2026-12-20"
        log.write_text("INFO x\n", encoding="utf-8")
        hidden = self.dir / "daemon-logs"
        hidden.mkdir()
        (hidden / "edamame_posture_1.2026-12-20").write_text(f"PGPASSWORD={FAKE}\n")
        log.chmod(0o000)
        hidden.chmod(0o000)
        try:
            proc = self._run(self.dir)
        finally:
            log.chmod(0o644)
            hidden.chmod(0o755)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        stderr = proc.stderr.decode()
        self.assertIn(f"::error file={log}::", stderr)
        self.assertIn(f"::error file={hidden}::", stderr)

    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_a_link_out_of_the_tree_is_not_followed_and_fails_the_run(self):
        # A link in a results tree must not have its
        # target rewritten, and its target must not go up as it is.
        outside = self.dir / "outside"
        outside.mkdir()
        target = outside / "secrets.txt"
        target.write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        tree = self.dir / "results"
        tree.mkdir()
        (tree / "a.log").write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        (tree / "linked.txt").symlink_to(target)
        (tree / "linked-dir").symlink_to(outside, target_is_directory=True)
        proc = self._run(tree)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        stderr = proc.stderr.decode()
        self.assertIn(f"::error file={tree / 'linked.txt'}::", stderr)
        self.assertIn(f"::error file={tree / 'linked-dir'}::", stderr)
        self.assertIn(FAKE, target.read_text(encoding="utf-8"), "the target is not rewritten")
        self.assertTrue((tree / "linked.txt").is_symlink())
        self.assertNotIn(FAKE, (tree / "a.log").read_text(encoding="utf-8"))

    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_a_link_within_the_tree_is_skipped(self):
        tree = self.dir / "results"
        (tree / "logs").mkdir(parents=True)
        log = tree / "logs" / "edamame_posture_1.2026-12-20"
        log.write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        (tree / "latest.log").symlink_to(log)
        (tree / "current").symlink_to(tree / "logs", target_is_directory=True)
        proc = self._run(tree)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(FAKE, log.read_text(encoding="utf-8"))
        self.assertTrue((tree / "latest.log").is_symlink())

    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_a_file_is_never_opened_through_a_link(self):
        target = self.dir / "target.txt"
        target.write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        link = self.dir / "link.txt"
        link.symlink_to(target)
        with self.assertRaises(sanitize_logs.SanitizeError):
            sanitize_logs.sanitize_file(link)
        # A file replaced by a link after the walk: the open refuses it.
        with self.assertRaises(OSError):
            sanitize_logs._write_no_follow(link, b"x")
        with self.assertRaises(OSError):
            sanitize_logs._read_no_follow(link)
        self.assertIn(FAKE, target.read_text(encoding="utf-8"))
        # Named on the command line, a link is taken as named.
        proc = self._run(link)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(FAKE, target.read_text(encoding="utf-8"))

    def test_a_writable_tree_exits_zero(self):
        (self.dir / "a.log").write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        proc = self._run(self.dir)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(FAKE, (self.dir / "a.log").read_text(encoding="utf-8"))

    @unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "needs bash")
    def test_the_wrappers(self):
        logs = self.dir / "var-log"
        logs.mkdir()
        (logs / "edamame_posture_7.2026-12-20").write_text(
            f"DEBUG cmd: sshpass -p {FAKE} ssh host\n", encoding="utf-8"
        )
        (logs / "unrelated.txt").write_text(f"PGPASSWORD={FAKE}\n", encoding="utf-8")
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PATH": os.environ.get("PATH", "")}
        # dump_logs.sh reads with sudo when it is not root; give it one that
        # only runs the command.
        shim = self.dir / "bin"
        shim.mkdir()
        (shim / "sudo").write_text('#!/bin/sh\n[ "$1" = -n ] && shift\nexec "$@"\n')
        (shim / "sudo").chmod(0o755)
        env["PATH"] = f"{shim}{os.pathsep}{env['PATH']}"
        dump = subprocess.run(
            ["bash", str(HERE / "dump_logs.sh"), str(logs), str(self.dir / "absent")],
            capture_output=True,
            env=env,
            check=True,
        )
        out = dump.stdout.decode()
        self.assertIn("sshpass -p " + REDACTED + " ssh host", out)
        self.assertNotIn(FAKE, out)
        self.assertNotIn("unrelated.txt", out)
        # sanitize_logs.sh passes the sanitizer's status through.
        ok = subprocess.run(
            ["bash", str(HERE / "sanitize_logs.sh"), str(logs)], capture_output=True, env=env
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertNotIn(FAKE, (logs / "unrelated.txt").read_text(encoding="utf-8"))
        if os.geteuid() != 0:
            locked = logs / "edamame_posture_8.2026-12-20"
            locked.write_text(f"GH_TOKEN={GHP}\n", encoding="utf-8")
            locked.chmod(0o444)
            try:
                failed = subprocess.run(
                    ["bash", str(HERE / "sanitize_logs.sh"), str(logs)], capture_output=True, env=env
                )
            finally:
                locked.chmod(0o644)
            self.assertEqual(failed.returncode, 1, failed.stderr)

    def test_stdin_is_filtered(self):
        proc = subprocess.run(
            [sys.executable, str(HERE / "sanitize_logs.py"), "-"],
            input=f"sudo cat log: mysql -p{FAKE}\n".encode(),
            capture_output=True,
            check=True,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        self.assertEqual(proc.stdout.decode(), f"sudo cat log: mysql -p{REDACTED}\n")


if __name__ == "__main__":
    unittest.main()
