"""End-to-end security boundaries; run with production and short-deadline binaries."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import test_tls
import subprocess
import sys
import tempfile
import time
import unittest

from concurrency_tests import Conn, port_candidate


TRANSFER = 1024 * 1024


class HardeningTests(unittest.TestCase):
    binary = None
    timeout_binary = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="nfsd-hardening-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "served"
        self.root.mkdir()
        (self.root / "sample").write_bytes(b"original")
        self.port = port_candidate()
        binary = self.timeout_binary if self._testMethodName.startswith("test_timeout") else self.binary
        self.log = tempfile.TemporaryFile()
        self.addCleanup(self.log.close)
        self.proc = subprocess.Popen(
            [binary, str(self.port), str(self.root), *test_tls.server_args],
            stdout=subprocess.DEVNULL, stderr=self.log,
        )
        self.addCleanup(self.stop_server)
        for _ in range(200):
            if self.proc.poll() is not None:
                self.log.seek(0)
                self.fail(self.log.read().decode(errors="replace"))
            try:
                self.client = self.connect()
                break
            except OSError:
                time.sleep(0.01)
        else:
            self.fail("Server did not start")

    def stop_server(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()

    def connect(self):
        client = Conn(self.port, timeout=4)
        self.addCleanup(client.close)
        return client

    def assert_closed(self, client):
        try:
            self.assertEqual(client.sock.recv(1), b"")
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
            pass
        except ssl.SSLError as error:
            self.assertEqual(error.reason, "UNEXPECTED_EOF_WHILE_READING")

    def bad_frame(self, frame):
        client = self.connect()
        client.send(frame)
        self.assertEqual(client.response(), (b"ER", b"01"))
        self.assert_closed(client)

    def wait_for_open(self, request, expected=(b"OK", b""), seconds=3):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            client = self.connect()
            result = client.request(request)
            client.close()
            if result == expected:
                return
            self.assertIn(result, [(b"ER", b"13"), (b"ER", b"14"), (b"ER", b"10")])
            time.sleep(0.02)
        self.fail(f"Open did not recover: {result!r}")

    def test_symlinks_and_special_files(self):
        outside = self.base / "outside"
        outside.write_bytes(b"untouched")
        (self.root / "escape").symlink_to(outside)
        (self.root / "dangling").symlink_to(self.base / "must-not-create")
        (self.root / "inside-link").symlink_to(self.root / "sample")
        (self.root / "subdirectory").mkdir()
        os.mkfifo(self.root / "fifo")
        for name in ("escape", "dangling", "inside-link", "subdirectory", "fifo"):
            for mode in ("R", "W"):
                with self.subTest(name=name, mode=mode):
                    self.assertEqual(self.client.request(f"OP|{mode}|1|{name}|".encode()), (b"ER", b"10"))
        self.assertEqual(outside.read_bytes(), b"untouched")
        self.assertFalse((self.base / "must-not-create").exists())
        self.assertEqual(self.client.request(b"LI|"), (b"TX", b"- sample\n"))

    def test_invalid_paths_and_unterminated_fields(self):
        for name in (b"", b".", b"..", b"../outside", b"/etc/passwd", b"a\0b", b"a" * 256):
            with self.subTest(name=name):
                self.bad_frame(b"OP|R|1|" + name + b"|")
        for frame in (b"OP|RR", b"CL|" + b"0" * 21, b"OP|R|1|" + b"a" * 256):
            self.bad_frame(frame)

    def test_hard_link_exclusion_before_truncate(self):
        os.link(self.root / "sample", self.root / "alias")
        other = self.connect()
        self.assertEqual(self.client.request(b"OP|R|1|sample|"), (b"OK", b""))
        self.assertEqual(other.request(b"OP|W|1|alias|"), (b"ER", b"13"))
        self.assertEqual((self.root / "sample").read_bytes(), b"original")
        self.assertIn(b"r alias\n", other.request(b"LI|")[1])
        self.assertEqual(self.client.request(b"CL|1|"), (b"OK", b""))
        self.assertEqual(other.request(b"OP|W|1|alias|"), (b"OK", b""))
        self.assertEqual(self.client.request(b"OP|R|1|sample|"), (b"ER", b"14"))

    def test_root_stays_pinned_and_list_offsets_are_independent(self):
        original = self.base / "original-root"
        self.root.rename(original)
        self.root.mkdir()
        (self.root / "sample").write_bytes(b"replacement")
        for client in (self.client, self.connect(), self.client):
            self.assertEqual(client.request(b"LI|"), (b"TX", b"- sample\n"))
        self.assertEqual(self.client.request(b"OP|R|1|sample|"), (b"OK", b""))
        self.assertEqual(self.client.request(b"RE|1|20|"), (b"TX", b"original"))
        self.assertEqual(self.client.request(b"OP|W|2|created|"), (b"OK", b""))
        self.assertTrue((original / "created").is_file())
        self.assertFalse((self.root / "created").exists())

    def test_transfer_boundaries_fragmentation_and_pipeline(self):
        name = b"n" * 255
        self.assertEqual(self.client.request(b"OP|W|1|" + name + b"|"), (b"OK", b""))
        data = (b"\0|\nabcde" * (TRANSFER // 8))
        header = b"WR|" + b"0" * 19 + b"1|" + b"0" * 13 + b"1048576|"
        self.client.send(header[:5])
        self.client.send(header[5:])
        for start in range(0, len(data), 7777):
            self.client.send(data[start:start + 7777])
        self.client.send(b"|CL|1|OP|R|2|" + name + b"|RE|2|1048576|CL|2|")
        for _ in range(3):
            self.assertEqual(self.client.response(), (b"OK", b""))
        self.assertEqual(self.client.response(), (b"TX", data))
        self.assertEqual(self.client.response(), (b"OK", b""))

    def test_oversize_counts_rejected_without_write_body(self):
        self.bad_frame(b"WR|1|1048577|")
        self.bad_frame(b"RE|1|1048577|")
        self.bad_frame(b"WR|1|18446744073709551615|")
        self.assertEqual(self.client.request(b"LI|")[0], b"TX")

    def test_receive_cap_allows_multiple_maximum_frames(self):
        self.assertEqual(self.client.request(b"OP|W|1|sample|"), (b"OK", b""))
        payload = b"x" * TRANSFER
        self.client.send((b"WR|1|1048576|" + payload + b"|") * 2 + b"CL|1|")
        for _ in range(3):
            self.assertEqual(self.client.response(), (b"OK", b""))
        self.assertEqual((self.root / "sample").stat().st_size, 2 * TRANSFER)

    def test_open_file_limits_and_disconnect_recovery(self):
        clients = [self.client] + [self.connect() for _ in range(7)]
        for client in clients:
            for fd in range(32):
                self.assertEqual(client.request(f"OP|R|{fd}|sample|".encode()), (b"OK", b""))
        self.assertEqual(self.client.request(b"OP|W|99|must-not-create|"), (b"ER", b"10"))
        self.assertFalse((self.root / "must-not-create").exists())
        extra = self.connect()
        self.assertEqual(extra.request(b"OP|R|1|sample|"), (b"ER", b"10"))
        self.assertEqual(self.client.request(b"CL|0|"), (b"OK", b""))
        self.assertEqual(extra.request(b"OP|R|1|sample|"), (b"OK", b""))
        extra.close()
        self.wait_for_open(b"OP|R|1|sample|")
        for client in clients:
            client.close()
        self.wait_for_open(b"OP|W|1|sample|")

    def test_client_file_limit_without_global_exhaustion(self):
        for fd in range(32):
            self.assertEqual(self.client.request(f"OP|R|{fd}|sample|".encode()), (b"OK", b""))
        self.assertEqual(self.client.request(b"OP|R|32|sample|"), (b"ER", b"10"))
        other = self.connect()
        self.assertEqual(other.request(b"OP|R|32|sample|"), (b"OK", b""))
        self.assertEqual(self.client.request(b"CL|0|"), (b"OK", b""))
        self.assertEqual(self.client.request(b"OP|R|32|sample|"), (b"OK", b""))

    def test_timeout_handshake(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as raw:
            self.assertEqual(self.client.request(b"LI|")[0], b"TX")
            self.assertEqual(raw.recv(1), b"")

    def test_reader_policy(self):
        reader = Conn(self.port, identity="reader")
        self.addCleanup(reader.close)
        self.assertIn(b"sample", reader.request(b"LI|")[1])
        reader.send(b"OP|W|1|sample|OP|W|2|new|WR|1|3|abc|OP|R|1|sample|RE|1|8|CL|1|")
        for _ in range(3):
            self.assertEqual(reader.response(), (b"ER", b"15"))
        self.assertEqual(reader.response(), (b"OK", b""))
        self.assertEqual(reader.response(), (b"TX", b"original"))
        self.assertEqual(reader.response(), (b"OK", b""))
        self.assertFalse((self.root / "new").exists())

    def assert_rejected(self, identity):
        address = ("127.0.0.1", self.port)
        try:
            sock = (socket.create_connection(address, timeout=2)
                    if identity == "plaintext" else test_tls.connect(address, 2, identity))
            with sock:
                sock.sendall(b"OP|W|1|sample|LI|")
                first = sock.recv(1)
                if identity == "plaintext" and first == b"\x15":
                    # A TLS alert, never a file-protocol response.
                    self.assertEqual(sock.recv(1), b"\x03")
                else:
                    self.assertEqual(first, b"")
        except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
            pass

    def test_authentication_required(self):
        # Run rejected peers independently of the established writer.
        with ThreadPoolExecutor(max_workers=1) as peer:
            for identity in (None, "unknown", "plaintext"):
                with self.subTest(identity=identity):
                    peer.submit(self.assert_rejected, identity).result()
                    self.assertEqual((self.root / "sample").read_bytes(), b"original")
                    self.assertEqual(self.client.request(b"LI|")[0], b"TX")

    def test_invalid_policy_fails_before_listening(self):
        policy = self.base / "invalid"
        valid = test_tls.server_args[-1].read_text()
        for contents in ("", valid + valid, valid.replace("reader", "admin"),
                         valid + "malformed\n"):
            policy.write_text(contents)
            result = subprocess.run(
                [self.binary, str(port_candidate()), str(self.root),
                 *test_tls.server_args[:-1], policy], capture_output=True, timeout=2)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"access policy", result.stderr)

    def test_connection_limit_and_slot_reuse(self):
        clients = [self.client]
        for _ in range(63):
            client = self.connect()
            self.assertEqual(client.request(b"LI|")[0], b"TX")
            clients.append(client)
        with self.assertRaises((ConnectionError, ssl.SSLError)):
            self.connect()
        self.assertEqual(self.client.request(b"LI|")[0], b"TX")
        clients.pop().close()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            replacement = self.connect()
            try:
                self.assertEqual(replacement.request(b"LI|")[0], b"TX")
                break
            except (OSError, AssertionError):
                replacement.close()
                time.sleep(0.02)
        else:
            self.fail("Connection slot was not released")

    def test_listing_limit_and_recovery(self):
        # 4097 * (253-byte name + status/space/newline) exceeds 1 MiB.
        paths = []
        for i in range(4097):
            path = self.root / (f"{i:04d}" + "x" * 249)
            path.touch()
            paths.append(path)
        self.assertEqual(self.client.request(b"LI|"), (b"ER", b"10"))
        for path in paths[-2:]:
            path.unlink()
        result = self.client.request(b"LI|")
        self.assertEqual(result[0], b"TX")
        self.assertLessEqual(len(result[1]), TRANSFER)

    def test_timeout_idle_releases_files(self):
        self.assertEqual(self.client.request(b"OP|W|1|sample|"), (b"OK", b""))
        started = time.monotonic()
        self.assert_closed(self.client)
        self.assertGreater(time.monotonic() - started, 1.5)
        self.wait_for_open(b"OP|W|1|sample|")

    def test_timeout_partial_request_cannot_be_extended(self):
        self.assertEqual(self.client.request(b"OP|W|1|sample|"), (b"OK", b""))
        self.client.send(b"WR|1|100|")
        started = time.monotonic()
        # Keep delivering bytes more frequently than the request deadline.
        for _ in range(12):
            time.sleep(0.1)
            try:
                self.client.send(b"x")
            except OSError:
                break
        self.assert_closed(self.client)
        self.assertLess(time.monotonic() - started, 1.8)
        self.assertEqual((self.root / "sample").read_bytes(), b"")
        self.wait_for_open(b"OP|W|1|sample|")

    def test_timeout_partial_header_and_pipelined_tail(self):
        for prefix in (b"O", b"LI|O"):
            client = self.connect()
            client.send(prefix)
            if prefix.startswith(b"LI|"):
                self.assertEqual(client.response()[0], b"TX")
            started = time.monotonic()
            self.assert_closed(client)
            self.assertLess(time.monotonic() - started, 1.8)

    def test_timeout_stalled_response_releases_claim(self):
        with (self.root / "big").open("wb") as output:
            output.truncate(32 * TRANSFER)
        self.client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.assertEqual(self.client.request(b"OP|R|1|big|"), (b"OK", b""))
        # Enough queued output to exceed TCP send buffers; never read responses.
        self.client.send(b"RE|1|1048576|" * 32)
        self.wait_for_open(b"OP|W|1|big|", seconds=2)
        self.assertEqual(self.proc.poll(), None)

    def test_timeout_complete_pipeline_survives_response_delays(self):
        with (self.root / "big").open("wb") as output:
            output.truncate(12 * TRANSFER)
        self.client.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.assertEqual(self.client.request(b"OP|R|1|big|"), (b"OK", b""))
        self.client.send(b"RE|1|1048576|" * 12)
        for _ in range(12):
            # Total processing exceeds the assembly deadline, but each queued
            # request is already complete and each response makes timely progress.
            time.sleep(0.15)
            self.assertEqual(self.client.response(), (b"TX", b"\0" * TRANSFER))
        self.assertEqual(self.client.request(b"CL|1|"), (b"OK", b""))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: hardening_tests.py <nfsd> <nfsd_test_timeouts>")
    HardeningTests.binary = str(Path(sys.argv[1]).resolve())
    HardeningTests.timeout_binary = str(Path(sys.argv[2]).resolve())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
