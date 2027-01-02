import contextlib
import io
import threading
import unittest
from unittest import mock

import tls_grade


class JobsTest(unittest.TestCase):
    def test_servers_are_checked_together_and_listed_in_order(self):
        together = threading.Barrier(3, timeout=5)

        def inspect(target, timeout=5.0, starttls=None, warn_days=14):
            together.wait()
            return {"target": target, "grade": "A", "reasons": []}

        with mock.patch.object(tls_grade, "inspect", inspect), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(tls_grade.main(["c.test", "a.test", "b.test"]), 0)
        self.assertEqual(out.getvalue().split(), ["A", "c.test", "A", "a.test", "A", "b.test"])

if __name__ == "__main__":
    unittest.main()
