#!/usr/bin/env python3
"""The SneakPeek trigger's check that a copied interpreter runs: a slow first
start is tried once more, and a copy that cannot run says why.

Run:  python3 -m unittest discover -s tests/security -p 'test_sneakpeek_copy.py' -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "triggers"))
import trigger_sneakpeek  # noqa: E402


class CopyCheck(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def stand_in(self, body: str) -> list:
        """An interpreter's stand-in: it ignores the `-c <code>` it is given."""
        path = self.dir / "interpreter.py"
        path.write_text(body, encoding="utf-8")
        return [sys.executable, str(path)]

    def test_a_copy_that_runs(self) -> None:
        self.assertEqual(trigger_sneakpeek.why_copy_fails([sys.executable]), "")

    def test_a_slow_first_start_is_tried_again(self) -> None:
        mark = self.dir / "started"
        command = self.stand_in(
            "import pathlib, time\n"
            f"mark = pathlib.Path({str(mark)!r})\n"
            "first = not mark.exists()\n"
            "mark.write_text('x')\n"
            "time.sleep(60 if first else 0)\n"
            "print('ok')\n")
        self.assertEqual(trigger_sneakpeek.why_copy_fails(command, (3.0, 60.0)), "")

    def test_the_reason_is_told(self) -> None:
        broken = self.stand_in("import sys\nsys.exit('no module named x')\n")
        self.assertEqual(trigger_sneakpeek.why_copy_fails(broken), "exit status 1: no module named x")
        slow = self.stand_in("import time\ntime.sleep(60)\n")
        self.assertEqual(trigger_sneakpeek.why_copy_fails(slow, (0.5, 0.5)), "no answer in 0.5 s")
        self.assertIn("FileNotFoundError", trigger_sneakpeek.why_copy_fails([str(self.dir / "absent")]))


if __name__ == "__main__":
    unittest.main()
