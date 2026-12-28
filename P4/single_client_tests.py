#!/usr/bin/env python3

import os
import socket
import test_tls
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

### Single-client end-to-end tests for nfsd.
class NfsTests(unittest.TestCase):
    binary = None

    ### Set up a temporary directory and start the nfsd server.
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="nfsd-phase5-")
        self.directory = Path(self.tmp.name)
        (self.directory / "sample.txt").write_bytes(b"abcdef")
        (self.directory / "other.txt").write_bytes(b"xyz")
        
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]

        self.proc = subprocess.Popen(
            [self.binary, str(self.port), str(self.directory), *test_tls.server_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.sock = None
        try:
            for _ in range(100):
                if self.proc.poll() is not None:
                    detail = self.proc.stderr.read().decode(errors="replace")
                    self.fail(f"nfsd terminated at startup: {detail}")
                try:
                    self.sock = test_tls.connect(("127.0.0.1", self.port), timeout=2)
                    self.sock.settimeout(2)
                    break
                except (ConnectionRefusedError, TimeoutError, OSError):
                    time.sleep(0.01)
            if self.sock is None:
                self.fail("nfsd did not accept a connection")
        except BaseException:
            self.tearDown()
            raise

    ### Tear down the server and temporary directory.
    def tearDown(self):
        sock = getattr(self, "sock", None)
        if sock is not None:
            sock.close()
        proc = getattr(self, "proc", None)
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            if proc.stderr:
                proc.stderr.close()
        tmp = getattr(self, "tmp", None)
        if tmp is not None:
            tmp.cleanup()

    ### Send a message to the server.
    def send(self, message: bytes):
        self.sock.sendall(message)

    ### Read exactly n bytes from the server, or fail if the connection ends.
    def read_exact(self, n: int) -> bytes:
        parts = bytearray()
        while len(parts) < n:
            chunk = self.sock.recv(n - len(parts))
            if not chunk:
                self.fail(f"Connection ended after {len(parts)} of {n} expected bytes")
            parts.extend(chunk)
        return bytes(parts)

    ### Read a response field from the server, terminated by '|'.
    def field(self) -> bytes:
        field = bytearray()
        for _ in range(64):
            char = self.read_exact(1)
            if char == b"|":
                return bytes(field)
            field.extend(char)
        self.fail("Server did not terminate response field with '|'")

    ### Read a complete response from the server, returning a tuple of (type, body).
    def response(self):
        typ = self.field()
        if typ == b"OK":
            return typ, b""
        if typ == b"ER":
            return typ, self.field()
        if typ == b"TX":
            size_field = self.field()
            self.assertTrue(size_field.isdigit(), f"Invalid TX length {size_field!r}")
            count = int(size_field)
            self.assertLess(count, 8_000_000, "Unexpectedly huge TX response")
            body = self.read_exact(count)
            self.assertEqual(self.read_exact(1), b"|", "Missing final TX delimiter")
            return typ, body
        self.fail(f"Unexpected response type {typ!r}")

    ### Send a message and check that the response matches the expected tuple.
    def check(self, message: bytes, expected: tuple[bytes, bytes]):
        self.send(message)
        self.assertEqual(self.response(), expected)

    ### Test cases
    def test_01_initial_directory_listing(self):
        kind, body = self.response_after(b"LI|")
        self.assertEqual(kind, b"TX")
        self.assertEqual(set(body.splitlines()), {b"- sample.txt", b"- other.txt"})

    def response_after(self, msg: bytes):
        self.send(msg)
        return self.response()

    def test_02_open_read_sequential_eof(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"RE|1|2|", (b"TX", b"ab"))
        self.check(b"RE|1|99|", (b"TX", b"cdef"))
        self.check(b"RE|1|1|", (b"TX", b""))
        self.check(b"CL|1|", (b"OK", b""))

    def test_03_create_and_write_file(self):
        self.check(b"OP|W|1|created.txt|", (b"OK", b""))
        self.check(b"WR|1|5|hello|", (b"OK", b""))
        self.check(b"CL|1|", (b"OK", b""))
        self.assertEqual((self.directory / "created.txt").read_bytes(), b"hello")

    def test_04_open_for_write_truncates(self):
        self.check(b"OP|W|1|sample.txt|", (b"OK", b""))
        self.check(b"CL|1|", (b"OK", b""))
        self.assertEqual((self.directory / "sample.txt").read_bytes(), b"")

    def test_05_duplicate_client_descriptor_and_reuse(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"OP|R|1|other.txt|", (b"ER", b"01"))
        self.check(b"RE|1|3|", (b"TX", b"abc"))
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"OP|R|1|other.txt|", (b"OK", b""))
        self.check(b"CL|1|", (b"OK", b""))

    def test_06_unknown_descriptor_returns_error(self):
        self.check(b"RE|9|1|", (b"ER", b"12"))
        self.check(b"WR|9|1|Z|", (b"ER", b"12"))
        self.check(b"CL|9|", (b"ER", b"12"))

    def test_07_wrong_file_mode(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"WR|1|1|Z|", (b"ER", b"01"))
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"OP|W|2|sample.txt|", (b"OK", b""))
        self.check(b"RE|2|1|", (b"ER", b"01"))
        self.check(b"CL|2|", (b"OK", b""))

    def test_08_separate_read_positions(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"OP|R|2|sample.txt|", (b"OK", b""))
        self.check(b"RE|1|1|", (b"TX", b"a"))
        self.check(b"RE|2|1|", (b"TX", b"a"))
        self.check(b"RE|1|1|", (b"TX", b"b"))
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"CL|2|", (b"OK", b""))

    def test_09_single_client_access_conflicts(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"OP|W|2|sample.txt|", (b"ER", b"13"))
        self.assertEqual((self.directory / "sample.txt").read_bytes(), b"abcdef")
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"OP|W|2|sample.txt|", (b"OK", b""))
        self.check(b"OP|R|3|sample.txt|", (b"ER", b"14"))
        self.check(b"OP|W|3|sample.txt|", (b"ER", b"14"))
        self.check(b"CL|2|", (b"OK", b""))
        self.check(b"OP|R|3|sample.txt|", (b"OK", b""))
        self.check(b"CL|3|", (b"OK", b""))

    def test_10_directory_listing_changes(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"OP|W|2|other.txt|", (b"OK", b""))
        kind, body = self.response_after(b"LI|")
        self.assertEqual(kind, b"TX")
        self.assertEqual(set(body.splitlines()), {b"r sample.txt", b"w other.txt"})
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"CL|2|", (b"OK", b""))
        kind, body = self.response_after(b"LI|")
        self.assertEqual(kind, b"TX")
        self.assertEqual(set(body.splitlines()), {b"- sample.txt", b"- other.txt"})

    def test_11_multiple_messages_sent_together(self):
        self.send(b"OP|R|1|sample.txt|RE|1|2|CL|1|")
        self.assertEqual(self.response(), (b"OK", b""))
        self.assertEqual(self.response(), (b"TX", b"ab"))
        self.assertEqual(self.response(), (b"OK", b""))

    def test_12_fragmented_messages(self):
        self.send(b"OP|R|1|sam")
        time.sleep(0.02)
        self.send(b"ple.txt|")
        self.assertEqual(self.response(), (b"OK", b""))
        self.send(b"RE|1|")
        time.sleep(0.02)
        self.send(b"3|")
        self.assertEqual(self.response(), (b"TX", b"abc"))
        self.check(b"CL|1|", (b"OK", b""))

    def test_13_message_larger_than_receive_buffer(self):
        data = b"A" * 3500
        self.check(b"OP|W|1|large.txt|", (b"OK", b""))
        self.check(b"WR|1|3500|" + data + b"|", (b"OK", b""))
        self.check(b"CL|1|", (b"OK", b""))
        self.assertEqual((self.directory / "large.txt").read_bytes(), data)

    def test_14_binary_payload_with_delimiters_and_nul(self):
        data = b"A|B\n\x00C"
        self.check(b"OP|W|1|binary.dat|", (b"OK", b""))
        self.check(b"WR|1|6|" + data + b"|", (b"OK", b""))
        self.check(b"CL|1|", (b"OK", b""))
        self.assertEqual((self.directory / "binary.dat").read_bytes(), data)
        self.check(b"OP|R|2|binary.dat|", (b"OK", b""))
        self.check(b"RE|2|10|", (b"TX", data))
        self.check(b"CL|2|", (b"OK", b""))

    def test_15_missing_file(self):
        self.check(b"OP|R|1|missing.txt|", (b"ER", b"11"))

    def test_16_malformed_unknown_command_disconnects(self):
        self.check(b"XX|", (b"ER", b"01"))
        self.assertEqual(self.sock.recv(1), b"")

    def test_17_malformed_write_trailing_delimiter(self):
        self.check(b"OP|W|1|new.txt|", (b"OK", b""))
        self.check(b"WR|1|3|abcX", (b"ER", b"01"))
        self.assertEqual(self.sock.recv(1), b"")

    def test_18_open_files_released_after_disconnect(self):
        self.check(b"OP|W|1|sample.txt|", (b"OK", b""))
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.sock = test_tls.connect(("127.0.0.1", self.port), timeout=2)
        self.sock.settimeout(2)
        self.check(b"OP|R|2|sample.txt|", (b"OK", b""))
        self.check(b"CL|2|", (b"OK", b""))

    def test_19_leading_zeros_in_numeric_fields(self):
        self.check(b"OP|R|0001|sample.txt|", (b"OK", b""))
        self.check(b"RE|01|0002|", (b"TX", b"ab"))
        self.check(b"CL|0001|", (b"OK", b""))

    def test_20_zero_byte_read_write(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"RE|1|0|", (b"TX", b""))
        self.check(b"RE|1|1|", (b"TX", b"a"))
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"OP|W|2|zero.dat|", (b"OK", b""))
        self.check(b"WR|2|0||", (b"OK", b""))
        self.check(b"CL|2|", (b"OK", b""))
        self.assertEqual((self.directory / "zero.dat").read_bytes(), b"")

    def test_21_multiple_files_open_and_independent(self):
        self.check(b"OP|R|1|sample.txt|", (b"OK", b""))
        self.check(b"OP|R|2|other.txt|", (b"OK", b""))
        self.check(b"RE|2|2|", (b"TX", b"xy"))
        self.check(b"RE|1|3|", (b"TX", b"abc"))
        self.check(b"RE|2|2|", (b"TX", b"z"))
        self.check(b"RE|1|2|", (b"TX", b"de"))
        self.check(b"CL|1|", (b"OK", b""))
        self.check(b"CL|2|", (b"OK", b""))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 phase5_nfsd_tests.py ./nfsd", file=sys.stderr)
        sys.exit(2)
    NfsTests.binary = os.path.abspath(sys.argv[1])
    if not os.path.isfile(NfsTests.binary):
        print(f"Cannot find binary: {NfsTests.binary}", file=sys.stderr)
        sys.exit(2)
    sys.argv = [sys.argv[0]]
    unittest.main(verbosity=2)