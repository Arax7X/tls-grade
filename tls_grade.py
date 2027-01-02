#!/usr/bin/env python3
"""Grade the TLS setup of your own servers: protocol versions, certificate and HSTS."""
import argparse
import csv
import json
import os
import re
import socket
import ssl
import sys
import time
import warnings
from concurrent.futures import ThreadPoolExecutor

__version__ = "0.1.0"
VERSIONS = ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3")
# The old versions are asked for on purpose. Set once, as filters are shared between threads.
warnings.filterwarnings("ignore", r"ssl\.TLSVersion", DeprecationWarning)
# Services that start in plain text, and their usual ports.
STARTTLS_PORTS = {"smtp": 25, "imap": 143, "postgres": 5432}


def split_target(target, default=443):
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit():
        return target.strip("[]"), default
    return host.strip("[]"), int(port)


def read_targets(lines):
    return [t for t in (line.split("#")[0].strip() for line in lines) if t]


def read_reply(stream):
    """The code of one SMTP reply, which may run over several lines."""
    while True:
        line = stream.readline(1024)
        if not line:
            raise OSError("the mail server closed the connection")
        if line[3:4] != b"-":
            return line[:3]


def upgrade_smtp(raw, stream):
    if read_reply(stream) != b"220":
        raise OSError("the mail server did not greet us")
    for command, expected in ((b"EHLO [127.0.0.1]\r\n", b"250"), (b"STARTTLS\r\n", b"220")):
        raw.sendall(command)
        if read_reply(stream) != expected:
            raise OSError(f"the mail server refused {command.split()[0].decode()}")


def upgrade_imap(raw, stream):
    if not stream.readline(1024).upper().startswith(b"* OK"):
        raise OSError("the mail server did not greet us")
    raw.sendall(b"a1 STARTTLS\r\n")
    for _ in range(100):
        line = stream.readline(1024)
        if line.startswith(b"a1 "):
            if line[3:5].upper() == b"OK":
                return
            break
        if not line:
            break
    raise OSError("the mail server refused STARTTLS")


def upgrade_postgres(raw, stream):
    # The eight bytes that ask a PostgreSQL server to switch to TLS.
    raw.sendall((8).to_bytes(4, "big") + (80877103).to_bytes(4, "big"))
    if stream.read(1) != b"S":
        raise OSError("the database does not offer TLS")


def connect(host, port, timeout, starttls=None):
    """A connection that is ready for the TLS handshake."""
    raw = socket.create_connection((host, port), timeout=timeout)
    if not starttls:
        return raw
    upgrade = {"smtp": upgrade_smtp, "imap": upgrade_imap, "postgres": upgrade_postgres}[starttls]
    try:
        with raw.makefile("rb") as stream:
            upgrade(raw, stream)
    except BaseException:
        raw.close()
        raise
    return raw


def handshake(host, port, context, timeout, starttls=None):
    with connect(host, port, timeout, starttls) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.cipher()[0]


def accepts(host, port, version, timeout, starttls=None):
    """Whether the server completes a handshake using only this protocol version."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = getattr(ssl.TLSVersion, version)
    # Old versions are refused by the local library unless its security level is lowered.
    context.set_ciphers("ALL:@SECLEVEL=0")
    try:
        handshake(host, port, context, timeout, starttls)
    except (ssl.SSLError, ConnectionError):
        return False
    return True


def certificate_problem(host, port, timeout, cafile=None, starttls=None):
    context = ssl.create_default_context(cafile=cafile)
    try:
        handshake(host, port, context, timeout, starttls)
    except ssl.SSLCertVerificationError as error:
        return error.verify_message
    except ssl.SSLError as error:
        return error.reason or str(error)
    return None


def days_left(host, port, timeout, cafile=None, starttls=None):
    """Whole days until a trusted certificate runs out."""
    context = ssl.create_default_context(cafile=cafile)
    with connect(host, port, timeout, starttls) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            end = tls.getpeercert()["notAfter"]
    return int((ssl.cert_time_to_seconds(end) - time.time()) // 86400)


def hsts(host, port, timeout):
    """The Strict-Transport-Security header, or None."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
    for line in data.decode("latin-1").split("\r\n"):
        name, _, value = line.partition(":")
        if name.lower() == "strict-transport-security":
            return value.strip()
    return None


def max_age(header):
    """Seconds a browser is told to insist on HTTPS."""
    match = re.search(r'(?i)max-age\s*=\s*"?(\d+)', header)
    return int(match.group(1)) if match else 0


def grade(versions, cert_problem, header, days=None, web=True, warn_days=14):
    """Return a letter and the reasons for it."""
    reasons = []
    letter = "A"

    def lower(to, reason):
        nonlocal letter
        letter = max(letter, to)
        reasons.append(reason)

    if cert_problem:
        lower("F", f"certificate not trusted: {cert_problem}")
    if not versions.get("TLSv1_2") and not versions.get("TLSv1_3"):
        lower("F", "no modern protocol version (TLS 1.2 or 1.3)")
    old = [v.replace("v1_", "v1.").replace("TLSv", "TLS ") for v in ("TLSv1", "TLSv1_1") if versions.get(v)]
    if old:
        lower("C", f"still accepts {' and '.join(old)}")
    if not versions.get("TLSv1_3"):
        lower("B", "TLS 1.3 is not offered")
    if not web:
        pass
    elif header is None:
        lower("B", "no Strict-Transport-Security header")
    elif max_age(header) < 15552000:
        lower("B", "Strict-Transport-Security lasts under six months")
    if days is not None and days < warn_days:
        lower("B", f"certificate expires in {days} day(s)")
    return letter, reasons


def inspect(target, timeout=5.0, starttls=None, warn_days=14):
    host, port = split_target(target, STARTTLS_PORTS.get(starttls, 443))
    # Fail early and clearly when nothing is listening.
    socket.create_connection((host, port), timeout=timeout).close()
    versions = {v: accepts(host, port, v, timeout, starttls) for v in VERSIONS}
    problem = certificate_problem(host, port, timeout, starttls=starttls)
    try:
        header = None if starttls else hsts(host, port, timeout)
    except (OSError, ssl.SSLError):
        header = None
    days = None if problem else days_left(host, port, timeout, starttls=starttls)
    letter, reasons = grade(versions, problem, header, days, web=not starttls, warn_days=warn_days)
    return {"target": f"{host}:{port}", "grade": letter, "reasons": reasons, "versions": versions,
            "expires_in_days": days}


def cell(text):
    """Text that a spreadsheet shows and does not run as a formula."""
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tls-grade", description=__doc__)
    parser.add_argument("targets", nargs="*", help="host or host:port that you are allowed to test")
    parser.add_argument("--starttls", choices=sorted(STARTTLS_PORTS),
                        help="upgrade a mail or database connection first, on its usual port")
    parser.add_argument("--file", help="file with one target per line, # for comments")
    parser.add_argument("--jobs", type=int, default=8, help="servers to check at the same time (default 8)")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--warn-days", type=int, default=14,
                        help="lower the grade when a certificate has fewer days left (default 14)")
    parser.add_argument("--require", choices="ABC", default="C", help="worst grade that still passes")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--csv", action="store_true", help="a table for a spreadsheet")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    targets = list(args.targets)
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as handle:
                targets += read_targets(handle)
        except (OSError, UnicodeDecodeError) as error:
            parser.error(str(error))
    if not targets:
        parser.error("give a target or --file")
    results, failed = [], False
    # Waiting for servers is most of the work, so several are asked at once.
    with ThreadPoolExecutor(max(1, args.jobs)) as pool:
        waiting = [(target, pool.submit(inspect, target, args.timeout, args.starttls, args.warn_days)) for target in targets]
    for target, future in waiting:
        try:
            result = future.result()
        # A mistyped name or port raises these instead of a network error.
        except (OSError, ValueError, OverflowError) as error:
            print(f"tls-grade: {target}: {error}", file=sys.stderr)
            failed = True
            continue
        results.append(result)
        if not (args.json or args.csv):
            print(f"{result['grade']}  {result['target']}")
            for reason in result["reasons"]:
                print(f"   - {reason}")
    if args.csv:
        out = csv.writer(sys.stdout, lineterminator="\n")
        out.writerow(["target", "grade", "expires_in_days", "reasons"])
        for r in results:
            days = r.get("expires_in_days")
            out.writerow([cell(r["target"]), r["grade"], "" if days is None else days, cell("; ".join(r["reasons"]))])
    elif args.json:
        print(json.dumps(results, indent=2))
    if failed:
        return 2
    return 1 if any(r["grade"] > args.require for r in results) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
