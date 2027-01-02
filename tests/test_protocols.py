import socket
import threading
import unittest

import tls_grade


def server(talk):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        try:
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as stream:
                talk(connection, stream)
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return listener, thread


def upgrade(listener, protocol):
    with listener:
        tls_grade.connect("127.0.0.1", listener.getsockname()[1], 5, protocol).close()


class ProtocolTest(unittest.TestCase):
    def test_imap(self):
        heard = []

        def talk(connection, stream):
            connection.sendall(b"* OK ready\r\n")
            heard.append(stream.readline())
            connection.sendall(b"* noise\r\na1 OK go\r\n")

        listener, thread = server(talk)
        upgrade(listener, "imap")
        thread.join(5)
        self.assertEqual(heard, [b"a1 STARTTLS\r\n"])

    def test_postgres(self):
        heard = []

        def talk(connection, stream):
            heard.append(stream.read(8))
            connection.sendall(b"S")

        listener, thread = server(talk)
        upgrade(listener, "postgres")
        thread.join(5)
        self.assertEqual(heard, [bytes.fromhex("0000000804d2162f")])

    def test_a_database_without_tls_is_an_error(self):
        listener, _ = server(lambda connection, stream: (stream.read(8), connection.sendall(b"N")))
        with self.assertRaisesRegex(OSError, "does not offer TLS"):
            upgrade(listener, "postgres")

if __name__ == "__main__":
    unittest.main()
