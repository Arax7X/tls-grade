import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A server that answers, without any network in the test.
PROGRAM = """
import sys, tls_grade
tls_grade.inspect = lambda target, timeout=5.0, starttls=None, warn_days=14: {"target": target, "grade": "A", "reasons": [], "versions": {}}
sys.argv = ["tls-grade", "\\u0141odz.example"]
raise SystemExit(tls_grade.run())
"""


class NarrowOutputTests(unittest.TestCase):
    def test_a_name_the_output_cannot_hold_does_not_end_the_run(self):
        done = subprocess.run([sys.executable, "-c", PROGRAM], cwd=str(ROOT), capture_output=True, timeout=60,
                              env={**os.environ, "PYTHONIOENCODING": "cp1252"})
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertIn(b"\\u0141", done.stdout)


if __name__ == "__main__":
    unittest.main()
