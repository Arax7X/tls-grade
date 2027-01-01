import shutil
import ssl
import subprocess
import tempfile
import threading
import socket
import unittest
from pathlib import Path

import tls_grade

MODERN = {"TLSv1": False, "TLSv1_1": False, "TLSv1_2": True, "TLSv1_3": True}


class GradeTest(unittest.TestCase):
    def test_grades(self):
        self.assertEqual(tls_grade.grade(MODERN, None, "max-age=31536000")[0], "A")
        for weak in ("max-age=0", "max-age=300", "includeSubDomains"):
            self.assertEqual(tls_grade.grade(MODERN, None, weak)[0], "B", weak)
        self.assertEqual(tls_grade.grade(MODERN, None, None)[0], "B")
        self.assertEqual(tls_grade.grade({**MODERN, "TLSv1": True}, None, "x")[0], "C")
        self.assertEqual(tls_grade.grade(MODERN, "expired", "x")[0], "F")

    def test_target_file(self):
        self.assertEqual(tls_grade.read_targets(["# hosts\n", "a.test:8443 # x\n", "\n"]), ["a.test:8443"])

    def test_targets(self):
        self.assertEqual(tls_grade.split_target("a.test"), ("a.test", 443))
        self.assertEqual(tls_grade.split_target("a.test:8443"), ("a.test", 8443))


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class LocalServerTest(unittest.TestCase):
    def test_self_signed_server(self):
        with tempfile.TemporaryDirectory() as folder:
            key, cert = Path(folder) / "k.pem", Path(folder) / "c.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                           check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server = socket.create_server(("127.0.0.1", 0))

            def serve():
                while True:
                    try:
                        connection, _ = server.accept()
                    except OSError:
                        return
                    try:
                        with context.wrap_socket(connection, server_side=True) as tls:
                            tls.recv(1024)
                            tls.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    except OSError:
                        pass

            threading.Thread(target=serve, daemon=True).start()
            try:
                result = tls_grade.inspect(f"127.0.0.1:{server.getsockname()[1]}", timeout=1)
            finally:
                server.close()
        self.assertEqual(result["grade"], "F")
        self.assertTrue(result["versions"]["TLSv1_3"])
        self.assertFalse(result["versions"]["TLSv1"])


if __name__ == "__main__":
    unittest.main()
