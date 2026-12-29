#!/usr/bin/env python3
"""Tests of ci/gh_options_check.py, with the real gh and no request to GitHub.

Run: python3 -m unittest discover -s ci -p 'test_gh_options_check.py'
"""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "gh_options_check.py")
sys.path.insert(0, HERE)
import gh_options_check as check  # noqa: E402

GOOD = r"""
# gh release create --no-such-option is a comment
gh release upload "$TAG" "$FILE" --repo owner/name --clobber || exit 1
notes=$(gh release view "$TAG" --json assets,isDraft --jq '.assets[] | "--x \(.name)"')
gh run list \
  --workflow tests.yml --limit 30 --json databaseId
gh api "repos/$REPO/releases" --paginate -f a=b | grep --no-such-option x
echo "sign in with gh first"
"""

BAD = r"""
gh release upload "$TAG" "$FILE" --overwrite
gh release view "$TAG" --json assets,sha512
gh release publish "$TAG" --draft=false
gh release edit $Tag `
  --unknown-option x
"""


class GhOptionsCheck(unittest.TestCase):
    def run_on(self, text, **kwargs):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "step.sh")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            return subprocess.run([sys.executable, SCRIPT, path], capture_output=True, text=True, **kwargs)

    def test_what_gh_knows_passes(self):
        self.assertEqual(check.problems(GOOD), ([], 4))
        self.assertEqual(self.run_on(GOOD).returncode, 0)

    def test_what_gh_does_not_know_is_found(self):
        found, _ = check.problems(BAD)
        self.assertEqual(found, [
            (2, "gh release upload: no option --overwrite"),
            (3, "gh release view --json: no field sha512"),
            (4, "gh release publish: no such command"),
            (5, "gh release edit: no option --unknown-option"),
        ])
        result = self.run_on(BAD)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("step.sh:3: gh release view --json: no field sha512", result.stdout)

    def test_nothing_read_is_not_a_pass(self):
        self.assertEqual(self.run_on("echo nothing\n").returncode, 2)
        with tempfile.TemporaryDirectory() as empty:
            git_only = {"PATH": empty, "HOME": empty}
            result = self.run_on(GOOD, env=git_only)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("no gh to ask", result.stderr)

    def test_the_scripts_of_tests_are_left_out(self):
        for path in ("tools/release_tests/x.sh", "ci/test_y.sh", "a/chocolatey_retry_tests.ps1", "release_all.test.sh",
                     "tests/perf/run.sh"):
            self.assertTrue(check.TEST.search(path), path)
        for path in ("release_all.sh", ".github/workflows/tests.yml", "latest/publish.sh"):
            self.assertFalse(check.TEST.search(path), path)


if __name__ == "__main__":
    unittest.main()
