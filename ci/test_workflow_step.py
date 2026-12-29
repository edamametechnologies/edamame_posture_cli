"""Unit tests of ci/workflow_step.py: the step it runs is the workflow's own.

  python3 -m unittest discover -s ci -p 'test_*.py'
"""

import os
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml  # noqa: F401
except ImportError:
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import s3_stand_in  # noqa: E402

TOOL = os.path.join(HERE, "workflow_step.py")
WORKFLOW = """
jobs:
  a:
    steps:
      - name: Publish
        env: {TOKEN: "${{ secrets.TOKEN }}"}
        run: |
          echo "first $TOKEN"
          false
          echo unreachable
      - name: Twice
        run: echo dev
      - name: Expression
        shell: bash
        run: echo "${{ runner.temp }}/x"
      - name: Pipe
        shell: bash
        run: false | cat
      - name: Pipe without a shell
        run: false | cat
      - name: Undeclared
        run: |
          echo "key=${AWS_ACCESS_KEY_ID:-none} given=${GIVEN:-none} job=${OF_THE_JOB:-none} other=$(printenv OTHER)"
          MADE_HERE=1
          sh -c 'echo "made=${MADE_HERE:-none} runner=$RUNNER_TEMP"'
      - name: Upload
        env: {AWS_ACCESS_KEY_ID: "${{ secrets.K }}", GH_TOKEN: "${{ secrets.T }}"}
        run: echo uploaded
      - name: No key
        run: aws --version || echo ran
    env: {OF_THE_JOB: "${{ inputs.x }}"}
  b:
    steps:
      - name: Twice
        run: echo main
"""


@unittest.skipUnless(yaml, "needs PyYAML")
class WorkflowStep(unittest.TestCase):
    def step(self, *args, **env):
        with tempfile.NamedTemporaryFile("w", suffix=".yml") as f:
            f.write(WORKFLOW)
            f.flush()
            done = subprocess.run(
                [sys.executable, TOOL, f.name, *args],
                env={"PATH": os.environ["PATH"], **env},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                universal_newlines=True,
            )
        return done.returncode, done.stdout

    def test_the_step_runs_with_the_caller_s_environment_and_stops_at_an_error(self):
        self.assertEqual(self.step("Publish", TOKEN="t"), (1, "first t\n"))

    def test_a_variable_the_step_names_must_be_given(self):
        status, said = self.step("Publish")
        self.assertEqual(status, 1)
        self.assertIn("the step's env is not given: TOKEN", said)

    def test_a_variable_the_workflow_does_not_give_does_not_reach_the_step(self):
        names = ("AWS_ACCESS_KEY_ID", "GH_TOKEN", "GIVEN", "OF_THE_JOB", "MADE_HERE", "RUNNER_TEMP")
        self.assertEqual(
            self.step("Undeclared", **dict.fromkeys(names, "x")),
            (0, "key=none given=none job=x other=\nmade=none runner=x\n"),
        )

    def test_a_publishing_step_runs_against_the_stand_in_only(self):
        proxies = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")
        test = {
            "AWS_ACCESS_KEY_ID": s3_stand_in.ACCESS_KEY,
            "GH_TOKEN": "none",
            "S3_STAND_IN_PORT": "9",
            **dict.fromkeys(proxies, "http://127.0.0.1:9"),
        }
        self.assertEqual(self.step("Upload", **test), (0, "uploaded\n"))
        for name, value in (
            ("AWS_ACCESS_KEY_ID", "AKIAANOTHERONE"),
            ("GH_TOKEN", "ghp_another"),
            ("S3_STAND_IN_PORT", ""),
            *((proxy, "") for proxy in proxies),
        ):
            with self.subTest(name):
                status, said = self.step("Upload", **{**test, name: value})
                self.assertEqual(status, 1)
                self.assertIn("the step is not run", said)
                self.assertNotIn("uploaded", said)
        # The variables of the stand-in missing altogether.
        self.assertIn("the proxy of ci/s3_stand_in.py is not set", self.step("No key")[1])

    def test_a_name_that_is_not_one_step_is_refused(self):
        self.assertIn("has 2 steps named 'Twice'", self.step("Twice")[1])
        self.assertEqual(self.step("Twice", "--containing", "main"), (0, "main\n"))
        self.assertIn("has 0 steps named 'None'", self.step("None")[1])

    def test_an_expression_must_be_given(self):
        self.assertIn("no value for ${{ runner.temp }}", self.step("Expression")[1])
        self.assertEqual(self.step("Expression", "--set", "runner.temp=/t"), (0, "/t/x\n"))

    def test_the_shell_is_the_one_github_starts(self):
        self.assertEqual(self.step("Pipe")[0], 1)
        self.assertEqual(self.step("Pipe without a shell")[0], 0)


if __name__ == "__main__":
    unittest.main()
