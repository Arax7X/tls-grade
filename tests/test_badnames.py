import contextlib
import io
import unittest

import tls_grade


class BadTargetTest(unittest.TestCase):
    def test_a_mistyped_target_is_reported_and_the_rest_still_run(self):
        for bad in ("a..b", "a" * 70 + ".com", "127.0.0.1:99999"):
            with self.subTest(bad), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(tls_grade.main([bad, "--timeout", "1"]), 2)
            self.assertIn("tls-grade:", err.getvalue())

if __name__ == "__main__":
    unittest.main()
