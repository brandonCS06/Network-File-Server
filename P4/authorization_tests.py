"""Version 2 ACLs over the same mTLS connections as the legacy tests."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

import test_tls
from concurrency_tests import Conn, port_candidate


OK = (b"OK", b"")
DENIED = (b"ER", b"15")
USERS = "version 2\n\n" + "".join(
    "user " + line + "\n" for line in test_tls.server_args[-1].read_text().splitlines()
)
GRANTS = """
allow reader r shared
allow writer rw shared
allow writer r read only.txt
allow writer w inbox
allow writer rw new
"""


class PolicyServer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="nfsd-acl-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "served"
        self.root.mkdir()
        self.policy = self.root.parent / "policy"
        for name in ("shared", "read only.txt", "inbox", "secret"):
            (self.root / name).write_bytes(b"original")
        self.port = port_candidate()
        self.command = [self.binary, str(self.port), self.root,
                        *test_tls.server_args[:-1], self.policy]

    def connect(self, identity):
        client = Conn(self.port, identity=identity)
        self.addCleanup(client.close)
        return client

    def start(self, grants=GRANTS, users=USERS):
        self.policy.write_text(users + grants)
        self.log = log = tempfile.TemporaryFile()
        self.addCleanup(log.close)
        self.server = server = subprocess.Popen(self.command, stdout=subprocess.DEVNULL, stderr=log)
        self.addCleanup(server.wait, timeout=3)
        self.addCleanup(server.terminate)
        for _ in range(200):
            if server.poll() is not None:
                log.seek(0)
                self.fail(log.read().decode(errors="replace"))
            try:
                return self.connect("writer")
            except ConnectionRefusedError:
                time.sleep(0.01)
        self.fail("Server did not start")


class AuthorizationTests(PolicyServer):
    def test_listings_and_conflicts_are_per_identity(self):
        writer = self.start()
        reader = self.connect("reader")
        self.assertEqual(reader.request(b"LI|"), (b"TX", b"- shared\n"))
        self.assertEqual(reader.request(b"OP|R|1|shared|"), OK)
        self.assertEqual(reader.request(b"RE|1|8|"), (b"TX", b"original"))
        self.assertCountEqual(writer.request(b"LI|")[1].splitlines(),
                              [b"r shared", b"- read only.txt", b"- inbox"])
        self.assertEqual(writer.request(b"OP|W|1|shared|"), (b"ER", b"13"))
        self.assertEqual(reader.request(b"CL|1|"), OK)
        self.assertEqual(writer.request(b"OP|W|1|inbox|"), OK)
        self.assertEqual(reader.request(b"OP|R|1|inbox|"), DENIED)
        self.assertEqual(reader.request(b"LI|"), (b"TX", b"- shared\n"))

    def test_empty_grant_set_denies_even_writer(self):
        writer = self.start("")
        self.assertEqual(writer.request(b"LI|"), (b"TX", b""))
        for name in (b"secret", b"missing"):
            for mode in (b"R", b"W"):
                self.assertEqual(writer.request(b"OP|" + mode + b"|1|" + name + b"|"), DENIED)
        self.assertEqual((self.root / "secret").read_bytes(), b"original")
        self.assertFalse((self.root / "missing").exists())

    def test_read_and_write_only_grants_on_open_and_io(self):
        writer = self.start()
        writer.send(b"OP|W|1|read only.txt|OP|R|1|read only.txt|WR|1|3|abc|"
                    b"RE|1|8|CL|1|OP|R|1|inbox|OP|W|1|inbox|RE|1|0|WR|1|3|xyz|CL|1|")
        for result in [DENIED, OK, DENIED, (b"TX", b"original"), OK,
                       DENIED, OK, DENIED, OK, OK]:
            self.assertEqual(writer.response(), result)
        self.assertEqual((self.root / "read only.txt").read_bytes(), b"original")
        self.assertEqual((self.root / "inbox").read_bytes(), b"xyz")

    def test_creation_and_handle_modes(self):
        writer = self.start()
        self.assertEqual(writer.request(b"OP|R|1|new|"), (b"ER", b"11"))
        self.assertEqual(writer.request(b"OP|W|1|new|"), OK)
        self.assertEqual(writer.request(b"RE|1|2|"), (b"ER", b"01"))
        self.assertEqual(writer.request(b"WR|1|2|ok|"), OK)
        self.assertEqual(writer.request(b"CL|1|"), OK)
        self.assertEqual(writer.request(b"OP|R|1|new|"), OK)
        self.assertEqual(writer.request(b"RE|1|2|"), (b"TX", b"ok"))

    def test_hard_links_hidden_and_denied_before_truncation(self):
        os.link(self.root / "secret", self.root / "alias")
        writer = self.start("allow writer rw alias\n")
        self.assertEqual(writer.request(b"LI|"), (b"TX", b""))
        self.assertEqual(writer.request(b"OP|R|1|alias|"), DENIED)
        self.assertEqual(writer.request(b"OP|W|1|alias|"), DENIED)
        self.assertEqual((self.root / "secret").read_bytes(), b"original")

    def test_link_added_after_open_blocks_io_but_allows_close(self):
        writer = self.start()
        self.assertEqual(writer.request(b"OP|R|1|shared|"), OK)
        self.assertEqual(writer.request(b"OP|W|2|inbox|"), OK)
        os.link(self.root / "shared", self.root / "read-link")
        os.link(self.root / "inbox", self.root / "write-link")
        self.assertEqual(writer.request(b"RE|1|8|"), DENIED)
        self.assertEqual(writer.request(b"WR|2|3|abc|"), DENIED)
        self.assertEqual((self.root / "inbox").read_bytes(), b"")
        self.assertEqual(writer.request(b"CL|1|"), OK)
        self.assertEqual(writer.request(b"CL|2|"), OK)

    def test_case_alias_cannot_access_secret(self):
        writer = self.start("allow writer rw SECRET\n")
        self.assertEqual(writer.request(b"LI|"), (b"TX", b""))
        self.assertEqual(writer.request(b"OP|R|1|SECRET|"), (b"ER", b"11"))
        # Case-sensitive volumes permit creating a separate file.
        expected = DENIED if (self.root / "SECRET").exists() else OK
        self.assertEqual(writer.request(b"OP|W|1|SECRET|"), expected)
        self.assertEqual((self.root / "secret").read_bytes(), b"original")

    def test_maximum_filename_and_exact_matching(self):
        name = "a" * 255
        writer = self.start(f"allow writer rw {name}\n")
        self.assertEqual(writer.request(b"OP|W|1|aaa|"), DENIED)
        self.assertEqual(writer.request(f"OP|W|1|{name}|".encode()), OK)
        self.assertEqual(writer.request(b"LI|"), (b"TX", f"w {name}\n".encode()))

    def test_invalid_policy_rejected_at_startup(self):
        legacy = test_tls.server_args[-1].read_text()
        invalid = [
            "version 2\n", "version 3\n" + legacy, "version 2\n" + legacy,
            legacy + "allow writer rw shared\n", USERS + "version 2\n",
            USERS + "user reader writer " + "1" * 64,
            USERS + "user other reader " + legacy.split()[2],
            USERS + "user admin writer " + "z" * 64,
            USERS + "allow unknown r shared", USERS + "allow reader rw shared",
            USERS + "allow writer x shared", USERS + "allow writer r",
            USERS + GRANTS + "allow writer w shared",
        ]
        for name in (".", "..", "a/b", "a|b", "a\0b", "a" * 256, "trailing "):
            invalid.append(USERS + "allow writer rw " + name)
        for contents in invalid:
            with self.subTest(last_line=contents.splitlines()[-1]):
                self.policy.write_text(contents)
                result = subprocess.run(self.command, capture_output=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"access policy", result.stderr)


if __name__ == "__main__":
    AuthorizationTests.binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "./nfsd").resolve())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
