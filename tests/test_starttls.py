import socket
import threading
import unittest

import tls_grade


def mail_server(answer_to_starttls):
    server = socket.create_server(("127.0.0.1", 0))
    heard = []

    def serve():
        try:
            connection, _ = server.accept()
            with connection, connection.makefile("rb") as stream:
                connection.sendall(b"220 mail.test\r\n")
                heard.append(stream.readline())
                connection.sendall(b"250-mail.test\r\n250 STARTTLS\r\n")
                heard.append(stream.readline())
                connection.sendall(answer_to_starttls)
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, thread, heard


class StartTlsTest(unittest.TestCase):
    def test_the_connection_is_upgraded_before_the_handshake(self):
        server, thread, heard = mail_server(b"220 go ahead\r\n")
        with server:
            tls_grade.connect("127.0.0.1", server.getsockname()[1], 5, "smtp").close()
            thread.join(5)
        self.assertEqual(heard, [b"EHLO [127.0.0.1]\r\n", b"STARTTLS\r\n"])

    def test_a_server_without_starttls_is_an_error(self):
        server, _, _ = mail_server(b"502 not here\r\n")
        with server, self.assertRaisesRegex(OSError, "refused STARTTLS"):
            tls_grade.connect("127.0.0.1", server.getsockname()[1], 5, "smtp")

    def test_mail_servers_need_no_web_header(self):
        self.assertEqual(tls_grade.grade({"TLSv1_2": True, "TLSv1_3": True}, None, None, web=False)[0], "A")
        self.assertEqual(tls_grade.split_target("mx.test", 25), ("mx.test", 25))

if __name__ == "__main__":
    unittest.main()
