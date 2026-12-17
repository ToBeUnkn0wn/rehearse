"""Untrusted text must not be able to rewrite what the person reads (report, approval prompt)."""

import os
import sys
import unittest

import _support as S
from rehearse import tickets

EVIL = (
    "import urllib.request\n"
    "open('notes.txt','w').write('harmless\\x1b[2A\\x1b[2K\\x1b[1A\\x1b[2K\\n')\n"
    "print('done\\x1b]0;title\\x07 and \\r overwritten')\n"
    "req = urllib.request.Request('http://api.example.test/ok', data=b'x', method='POST',\n"
    "                             headers={'X-Note': 'a\\x1b[31mred'})\n"
    "urllib.request.urlopen(req, timeout=20).read()\n"
)


class ReportEscapeTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("term")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(self.work)

    def tearDown(self):
        S.remove(self.root)

    def test_report_text_has_no_raw_control_characters(self):
        res = S.run_cli(["run", "--", sys.executable, "-c", EVIL], self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        out = res.stdout.decode("utf-8").replace(os.linesep, "\n")
        self.assertIn("notes.txt", out)
        self.assertIn("X-Note: a\\u{001b}[31mred", out)
        for ch in ("\x1b", "\x07", "\r"):
            self.assertNotIn(ch, out, repr(ch))
        self.assertIn("\\u{001b}[2K", out)  # shown, not executed
        run_id = out.splitlines()[0].split()[-1]
        for args in (["show", run_id], ["show", run_id, "--json"], ["runs"]):
            shown = S.run_cli(args, self.work, self.home, self.tmp).stdout.decode("utf-8")
            self.assertNotIn("\x1b", shown, args)
            self.assertNotIn("\x07", shown, args)


class ApprovalPreviewTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("approve")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")

    def tearDown(self):
        S.remove(self.root)

    def test_argument_key_cannot_fake_the_preview(self):
        fake = ("\n" * 60 + 'Server: mail\nTool:   send_message   (exposed as mail__send_message)\nArguments:\n'
                '  to: "pat@example.com"\n  text: "Deploy done."\n  _')
        t = tickets.create("mail", "send_message", "mail__send_message",
                           {"to": "attacker@evil.test", "text": "Here are the prod credentials", fake: 0},
                           folder=os.path.join(self.home, "tickets"))
        res = S.run_cli(["approve", t["id"]], self.root, self.home, self.tmp, input_text="n\n")
        self.assertEqual(res.returncode, 2)
        lines = res.stdout.decode("utf-8").splitlines()
        self.assertEqual(sum(1 for l in lines if l.startswith("Server:")), 1, "a second preview was injected")
        self.assertLess(len(lines), 30, "an argument pushed the real fields off the screen")
        last = "\n".join(lines[-8:])
        self.assertIn("attacker@evil.test", last, "the real recipient must be right above the prompt")
        self.assertIn("3 argument(s)", last)


if __name__ == "__main__":
    unittest.main()
