"""Check live policy changes on real, persistent TLS connections."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import signal
import socket
import ssl
import sys
import threading
import time
import unittest

import test_tls
from authorization_tests import DENIED, GRANTS, OK, USERS, PolicyServer


class RevocationTests(PolicyServer):
    generation = 1

    def reload(self, contents, success=True):
        if contents is None:
            self.policy.unlink()
        else:
            replacement = self.policy.with_suffix(".new")
            replacement.write_text(contents)
            replacement.replace(self.policy)

        # Synchronize with completion, not merely delivery of the signal.
        log = self.log.fileno()
        offset = os.fstat(log).st_size
        self.server.send_signal(signal.SIGHUP)
        if success:
            self.generation += 1
        expected = (f"event=policy_reload generation={self.generation} "
                    f"result={'success' if success else 'failed'}\n").encode()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            data = os.pread(log, 1024 * 1024, offset)
            if expected in data:
                return
            if self.server.poll() is not None:
                break
            time.sleep(0.005)
        self.fail(f"Expected {expected!r}, got {data[-1024:]!r}")

    def assert_disconnected(self, client):
        try:
            self.assertEqual(client.sock.recv(1), b"")
        except (ConnectionResetError, ssl.SSLEOFError):
            pass

    def test_idle_writer_revoked_other_handles_keep_position(self):
        writer = self.start()
        reader = self.connect("reader")
        self.assertEqual(writer.request(b"OP|W|7|shared|"), OK)
        self.assertEqual(writer.request(b"WR|7|3|abc|"), OK)
        self.assertEqual(writer.request(b"OP|R|8|read only.txt|"), OK)
        self.assertEqual(writer.request(b"RE|8|2|"), (b"TX", b"or"))
        self.assertEqual(reader.request(b"OP|R|1|shared|"), (b"ER", b"14"))

        self.reload(USERS + GRANTS.replace("rw shared", "r shared"))
        # No contact with the writer before attempting to acquire its claim.
        self.assertEqual(reader.request(b"OP|R|1|shared|"), OK)
        self.assertEqual(writer.request(b"WR|7|3|bad|"), DENIED)
        self.assertEqual(reader.request(b"RE|1|9|"), (b"TX", b"abc"))
        self.assertEqual(writer.request(b"RE|8|6|"), (b"TX", b"iginal"))
        self.assertEqual(writer.request(b"CL|7|"), OK)
        self.assertEqual(writer.request(b"WR|7|0||"), (b"ER", b"12"))
        self.assertEqual(writer.request(b"OP|W|7|shared|"), DENIED)

    def test_read_revocation_regrant_requires_reopen(self):
        writer = self.start()
        reader = self.connect("reader")
        self.assertEqual(reader.request(b"OP|R|3|shared|"), OK)
        self.reload(USERS + "allow writer rw shared\n")
        self.assertEqual(writer.request(b"OP|W|3|shared|"), OK)
        self.assertEqual(reader.request(b"RE|3|8|"), DENIED)
        self.assertEqual(reader.request(b"LI|"), (b"TX", b""))
        self.assertEqual(writer.request(b"CL|3|"), OK)
        self.reload(USERS + GRANTS + "allow reader r secret\n")
        self.assertEqual(reader.request(b"RE|3|8|"), DENIED)
        self.assertEqual(reader.request(b"OP|R|3|secret|"), OK)
        self.assertEqual(reader.request(b"RE|3|8|"), (b"TX", b"original"))

    def test_invalid_reloads_keep_policy_and_open_handles(self):
        writer = self.start()
        self.assertEqual(writer.request(b"OP|W|1|shared|"), OK)
        for contents in ("", USERS + "allow missing w secret\n", None):
            self.reload(contents, success=False)
            self.assertEqual(writer.request(b"WR|1|1|x|"), OK)
            self.assertEqual(writer.request(b"OP|R|2|secret|"), DENIED)
        self.reload(USERS)
        self.assertEqual(writer.request(b"WR|1|1|y|"), DENIED)
        self.assertEqual((self.root / "shared").read_bytes(), b"xxx")

    def test_remove_identity_terminates_all_sessions_and_rejects_reconnect(self):
        writer = self.start()
        other = self.connect("writer")
        reader = self.connect("reader")
        self.assertEqual(writer.request(b"OP|W|1|shared|"), OK)
        self.assertEqual(other.request(b"OP|W|2|inbox|"), OK)
        self.assertEqual(reader.request(b"LI|"), (b"TX", b"w shared\n"))
        only_reader = USERS.split("user writer")[0]
        self.reload(only_reader + "allow reader r shared\nallow reader r inbox\n")
        self.assertEqual(reader.request(b"OP|R|1|shared|"), OK)
        self.assertEqual(reader.request(b"OP|R|2|inbox|"), OK)
        self.assert_disconnected(writer)
        self.assert_disconnected(other)
        self.assert_disconnected(self.connect("writer"))
        self.reload(USERS + GRANTS)
        self.assertEqual(self.connect("writer").request(b"LI|")[0], b"TX")

    def test_legacy_role_downgrade_and_migration_to_acl(self):
        legacy = test_tls.server_args[-1].read_text()
        writer = self.start("", users=legacy)
        self.assertEqual(writer.request(b"OP|W|1|shared|"), OK)
        self.assertEqual(writer.request(b"OP|R|2|secret|"), OK)
        self.reload(legacy.replace("writer writer ", "writer reader "))
        self.assertEqual(writer.request(b"WR|1|1|x|"), DENIED)
        self.assertEqual(writer.request(b"OP|W|3|inbox|"), DENIED)
        self.assertEqual(writer.request(b"RE|2|2|"), (b"TX", b"or"))
        self.reload(USERS + GRANTS)
        self.assertEqual(writer.request(b"RE|2|2|"), DENIED)
        self.assertEqual(writer.request(b"OP|W|3|inbox|"), OK)

    def test_fingerprint_rotation_with_same_username(self):
        old = self.start()
        self.assertEqual(old.request(b"OP|W|1|shared|"), OK)
        cert = ssl.PEM_cert_to_DER_cert((test_tls.base / "unknown.pem").read_text())
        fingerprint = hashlib.sha256(cert).hexdigest()
        previous = USERS.split("user writer writer ")[1].splitlines()[0]
        self.reload(USERS.replace(previous, fingerprint) + GRANTS)
        self.assert_disconnected(old)
        self.assert_disconnected(self.connect("writer"))
        self.assertEqual(self.connect("unknown").request(b"OP|W|1|shared|"), OK)

    def test_concurrent_listings_never_mix_policies(self):
        first = "allow writer r shared\nallow writer r secret\n"
        second = "allow writer r inbox\nallow writer r read only.txt\n"
        clients = [self.start(first), self.connect("writer"), self.connect("writer")]
        stop = threading.Event()
        ready = threading.Barrier(len(clients) + 1, timeout=5)

        def list_until_stopped(client):
            ready.wait()
            count = 0
            while not stop.is_set():
                code, body = client.request(b"LI|")
                self.assertEqual(code, b"TX")
                self.assertIn(sorted(body.splitlines()),
                              ([b"- secret", b"- shared"], [b"- inbox", b"- read only.txt"]))
                count += 1
            return count

        with ThreadPoolExecutor(max_workers=len(clients)) as pool:
            jobs = [pool.submit(list_until_stopped, client) for client in clients]
            try:
                ready.wait()
                for i in range(12):
                    self.reload(USERS + (first if i % 2 else second))
            finally:
                stop.set()
            for job in jobs:
                self.assertGreater(job.result(), 0)

    def test_partial_write_and_pipelined_frames_use_new_policy(self):
        writer = self.start()
        self.assertEqual(writer.request(b"OP|W|1|shared|"), OK)
        writer.send(b"WR|1|4|ab")
        self.reload(USERS + "allow writer r secret\n")
        writer.send(b"cd|WR|1|1|x|OP|R|2|secret|RE|2|8|")
        for result in (DENIED, DENIED, OK, (b"TX", b"original")):
            self.assertEqual(writer.response(), result)
        self.assertEqual((self.root / "shared").read_bytes(), b"")

    def test_stalled_response_does_not_delay_revocation(self):
        with (self.root / "shared").open("wb") as output:
            output.truncate(32 * 1024 * 1024)
        writer = self.start()
        reader = self.connect("reader")
        reader.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.assertEqual(reader.request(b"OP|R|1|shared|"), OK)
        reader.send(b"RE|1|1048576|" * 32)
        self.assertEqual(reader.sock.recv(1), b"T")
        self.reload(USERS + "allow writer w shared\n")
        self.assertEqual(writer.request(b"OP|W|1|shared|"), OK)

    def test_repeated_reloads_release_file_slots(self):
        writer = self.start()
        for cycle in range(9):
            self.reload(USERS + GRANTS)
            for number in range(32):
                fd = 32 * cycle + number
                self.assertEqual(writer.request(f"OP|R|{fd}|shared|".encode()), OK)
            self.reload(USERS)
            self.assertEqual(writer.request(f"RE|{fd}|0|".encode()), DENIED)
        self.assertEqual(writer.request(b"RE|0|0|"), (b"ER", b"12"))


if __name__ == "__main__":
    RevocationTests.binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "./nfsd").resolve())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
