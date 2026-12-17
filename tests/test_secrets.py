"""Secrets on the command line and in program output must never be printed or saved."""

import os
import sys
import unittest

import _support as S
from rehearse import redact

SECRET = "sk-live-E2ESECRET-4242"


class ArgvRedactionTest(unittest.TestCase):
    def check(self, argv, secret, keep=()):
        shown, found = redact.redact_argv(argv)
        joined = "\x00".join(shown)
        self.assertNotIn(secret, joined, shown)
        for k in keep:
            self.assertIn(k, joined, shown)
        self.assertIn(secret, "\x00".join(found))
        self.assertEqual(len(shown), len(argv))
        return shown

    def test_header_args(self):
        shown = self.check(["curl", "-H", "Authorization: Bearer sk-live-CURLSECRET", "https://x/y"],
                           "sk-live-CURLSECRET", keep=["Authorization: [redacted", "https://x/y"])
        self.assertEqual(shown[0], "curl")
        self.check(["curl", "-H", "X-Api-Key: abcdef123"], "abcdef123", keep=["X-Api-Key: [redacted"])
        self.check(["curl", "--header=X-Auth-Token: tok123456"], "tok123456")

    def test_user_flags(self):
        shown = self.check(["curl", "-u", "ana:pa55word!", "https://x"], "pa55word!", keep=["ana:[redacted"])
        self.check(["curl", "--user=ana:pa55word!", "https://x"], "pa55word!", keep=["ana:"])
        self.assertEqual(redact.redact_argv(["psql", "-U", "postgres"])[0], ["psql", "-U", "postgres"])

    def test_secret_flags(self):
        self.check(["tool", "--token", "tok-999999"], "tok-999999", keep=["--token"])
        self.check(["tool", "--password", "hunter22"], "hunter22")
        self.check(["tool", "--api-key=key-777777"], "key-777777", keep=["--api-key="])
        self.check(["tool", "--client-secret", "cs-123456"], "cs-123456")
        self.assertEqual(redact.redact_argv(["tool", "--name", "value", "-v"])[0], ["tool", "--name", "value", "-v"])

    def test_key_value_body_and_query(self):
        self.check(["curl", "-d", "user=ana&password=hunter22&x=1"], "hunter22", keep=["user=ana", "x=1"])
        self.check(["curl", "https://h/p?access_token=tok-555555&q=1"], "tok-555555", keep=["q=1", "https://h/p?"])

    def test_userinfo_and_bare_tokens(self):
        self.check(["git", "clone", "https://ana:ghp_secret123@github.com/x/y"], "ghp_secret123",
                   keep=["github.com/x/y"])
        self.check(["echo", "use Bearer abc.def.ghi123 now"], "abc.def.ghi123", keep=["use Bearer"])
        self.check(["echo", "Basic YW5hOmh1bnRlcjI="], "YW5hOmh1bnRlcjI=")

    def test_code_strings(self):
        code = 'requests.post(u, json={"password": "hunter22"}, headers={"Authorization": "Bearer tok-1234567"})'
        shown, _ = redact.redact_argv(["python", "-c", code])
        self.assertNotIn("hunter22", shown[2])
        self.assertNotIn("tok-1234567", shown[2])
        shown, _ = redact.redact_argv(["python", "-c", "login(password='hunter22')"])
        self.assertNotIn("hunter22", shown[2])

    def test_output_redaction_and_literals(self):
        out = redact.redact_output("> Authorization: Bearer tok-1234567\nplain tok-1234567 again\n", ["tok-1234567"])
        self.assertNotIn("tok-1234567", out)
        self.assertIn("plain", out)
        # short values are not scrubbed as literals (would wreck the text)
        self.assertEqual(redact.scrub_literals("a b c", ["b"]), "a b c")


class EndToEndSecretTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("secrets")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(self.work)
        self.world = S.CountingServer()

    def tearDown(self):
        self.world.close()
        S.remove(self.root)

    def test_secret_appears_nowhere_under_rehearse_home(self):
        code = (
            "import sys, urllib.request\n"
            "tok = sys.argv[3]\n"
            "print('Authorization: Bearer ' + tok)\n"
            "print('retrying with token=' + tok)\n"
            "print('raw value:', tok)\n"
            "sys.stderr.write('debug: Bearer ' + tok + '\\n')\n"
            "req = urllib.request.Request(sys.argv[1], data=('note=hello&api_key=' + tok).encode(),\n"
            "                             headers={'Authorization': 'Bearer ' + tok}, method='POST')\n"
            "urllib.request.urlopen(req, timeout=20).read()\n"
        )
        url = "http://127.0.0.1:%d/hook" % self.world.port
        argv = ["--", sys.executable, "-c", code, url, "--token", SECRET,
                "Authorization: Bearer " + SECRET]
        res = S.run_cli(["run"] + argv, self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        printed = res.stdout.decode("utf-8", "replace") + res.stderr.decode("utf-8", "replace")
        self.assertNotIn(SECRET, printed)
        self.assertIn("raw value: [redacted", printed)
        self.assertEqual(self.world.hits, [])
        checked = 0
        for dirpath, _dirs, files in os.walk(self.home):
            for fn in files:
                with open(os.path.join(dirpath, fn), "rb") as f:
                    data = f.read()
                self.assertNotIn(SECRET.encode(), data, os.path.join(dirpath, fn))
                checked += 1
        self.assertGreaterEqual(checked, 3)  # report.json, stdout.txt, stderr.txt
        listing = S.run_cli(["runs"], self.work, self.home, self.tmp)
        self.assertNotIn(SECRET, listing.stdout.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
