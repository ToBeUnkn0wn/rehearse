"""Commit locks: a lock left by a gate that died is recognised, and discard respects a live lock."""

import json
import os
import socket
import stat
import subprocess
import sys
import unittest

import _support as S
from rehearse import tickets


def dead_pid():
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


class CommitLockTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("lock")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.folder = os.path.join(self.home, "tickets")
        self.t = tickets.create("mail", "send_message", "mail__send_message", {"to": "a@example.com"},
                                folder=self.folder)

    def tearDown(self):
        S.remove(self.root)

    def set_status(self, status):
        self.t["status"] = status
        self.t["approved_hash"] = self.t["hash"]
        tickets.save(self.t, self.folder)

    def write_lock(self, pid):
        with open(os.path.join(self.folder, self.t["id"] + ".json.lock"), "w") as f:
            json.dump({"pid": pid, "host": socket.gethostname(), "created": "2026-12-17T00:00:00+00:00"}, f)

    def cli(self, *args):
        return S.run_cli(list(args), self.root, self.home, self.tmp)

    def status(self):
        return tickets.load(self.t["id"], self.folder)["status"]

    def test_interrupted_commit_can_be_discarded(self):
        self.set_status("committing")
        self.write_lock(dead_pid())
        res = self.cli("discard", self.t["id"])
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(self.status(), "discarded")
        self.assertIn("may or may not have run", res.stdout.decode())

    def test_live_lock_blocks_discard(self):
        self.set_status("approved")
        self.write_lock(os.getpid())  # this test process is alive
        res = self.cli("discard", self.t["id"])
        self.assertEqual(res.returncode, 2, res.stdout.decode())
        self.assertEqual(self.status(), "approved")

    def test_gate_reports_interrupted_commit(self):
        from rehearse.gate import Gate
        self.set_status("committing")
        self.write_lock(dead_pid())
        gate = Gate({"servers": {"mail": {"command": "unused"}}}, ticket_folder=self.folder)
        res = gate.commit(self.t["id"])
        text = res["content"][0]["text"]
        self.assertTrue(res["isError"])
        self.assertIn("interrupted", text)
        self.assertEqual(self.status(), "committing", "an interrupted commit is never sent again")
        self.assertFalse(os.path.exists(os.path.join(self.folder, self.t["id"] + ".json.lock")))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_ticket_files_are_private(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.folder).st_mode), 0o700)
        path = os.path.join(self.folder, self.t["id"] + ".json")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        tickets.save(self.t, self.folder)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
