import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

import tls_grade


GOOD = {"TLSv1_2": True, "TLSv1_3": True}
HSTS = "max-age=31536000"


class ExpiryTest(unittest.TestCase):
    def test_a_certificate_about_to_run_out_lowers_the_grade(self):
        letter, reasons = tls_grade.grade(GOOD, None, HSTS, 3)
        self.assertEqual((letter, reasons), ("B", ["certificate expires in 3 day(s)"]))
        self.assertEqual(tls_grade.grade(GOOD, None, HSTS, 60)[0], "A")

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_the_days_are_read_from_a_real_certificate(self):
        with tempfile.TemporaryDirectory() as folder:
            key, cert = Path(folder) / "k.pem", Path(folder) / "c.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "5",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-addext", "keyUsage=digitalSignature,keyEncipherment,keyCertSign",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server = socket.create_server(("127.0.0.1", 0))

            def serve():
                try:
                    connection, _ = server.accept()
                    with context.wrap_socket(connection, server_side=True) as tls:
                        tls.recv(1)
                except OSError:
                    pass

            threading.Thread(target=serve, daemon=True).start()
            try:
                days = tls_grade.days_left("127.0.0.1", server.getsockname()[1], 5, str(cert))
            finally:
                server.close()
        self.assertIn(days, (4, 5))

if __name__ == "__main__":
    unittest.main()
