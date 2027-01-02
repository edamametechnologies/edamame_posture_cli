#!/usr/bin/env python3
"""split_portal_key.sh: the Portal key of an environment file goes into a file
of its own, readable by one account, and is never printed."""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY = "edm_live_made_up_for_a_test"


class SplitPortalKey(unittest.TestCase):
    def split(self, content, before=None):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = folder / "source.env"
        source.write_text(content)
        out = folder / "out"
        out.mkdir()
        if before is not None:
            (out / "portal.key").write_text(before)
            os.chmod(out / "portal.key", 0o644)
        done = subprocess.run(
            ["bash", str(HERE / "split_portal_key.sh"), str(source), str(out)],
            env={"PATH": os.environ["PATH"]},
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertNotIn(KEY, done.stdout + done.stderr)
        return out, done.stdout

    def test_the_key_and_the_rest_are_apart_and_private(self):
        for line in (
            f"EDAMAME_LLM_API_KEY={KEY}",
            f'export EDAMAME_LLM_API_KEY="{KEY}"',
            f"  EDAMAME_LLM_API_KEY='{KEY}'\r",
        ):
            with self.subTest(line=line):
                out, said = self.split(f"# kept\nA=1\n{line}\nB=2\n", before="earlier")
                self.assertIn("set", said)
                self.assertEqual((out / "portal.key").read_text(), KEY + "\n")
                self.assertEqual((out / "posture.env").read_text(), "# kept\nA=1\nB=2\n")
                for name in ("portal.key", "posture.env"):
                    mode = stat.S_IMODE((out / name).stat().st_mode)
                    self.assertEqual(mode, 0o600, name)

    def test_the_last_line_wins_as_systemd_reads_it(self):
        out, _ = self.split(f"EDAMAME_LLM_API_KEY=earlier\nEDAMAME_LLM_API_KEY={KEY}\n")
        self.assertEqual((out / "portal.key").read_text(), KEY + "\n")

    def test_no_key_leaves_no_key_file(self):
        for content in ("A=1\n", "EDAMAME_LLM_API_KEY=\nA=1\n", "#EDAMAME_LLM_API_KEY=x\nA=1\n"):
            with self.subTest(content=content):
                out, said = self.split(content, before="earlier")
                self.assertIn("none", said)
                self.assertFalse((out / "portal.key").exists())
                self.assertIn("A=1\n", (out / "posture.env").read_text())


if __name__ == "__main__":
    unittest.main()
