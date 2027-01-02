import unittest

import tls_grade


GOOD = {"TLSv1_2": True, "TLSv1_3": True}


class WarnDaysTest(unittest.TestCase):
    def test_the_window_can_be_widened(self):
        header = "max-age=31536000"
        self.assertEqual(tls_grade.grade(GOOD, None, header, 20)[0], "A")
        self.assertEqual(tls_grade.grade(GOOD, None, header, 20, warn_days=30)[0], "B")

if __name__ == "__main__":
    unittest.main()
