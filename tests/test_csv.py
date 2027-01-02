import contextlib
import io
import unittest
from unittest import mock

import tls_grade


class CsvTest(unittest.TestCase):
    def test_one_row_for_each_server(self):
        result = {"target": "a.test:443", "grade": "B", "reasons": ["one", "two"], "expires_in_days": 0}
        with mock.patch.object(tls_grade, "inspect", lambda *a, **k: result):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                tls_grade.main(["a.test", "--csv"])
        self.assertEqual(out.getvalue(), "target,grade,expires_in_days,reasons\na.test:443,B,0,one; two\n")

if __name__ == "__main__":
    unittest.main()
