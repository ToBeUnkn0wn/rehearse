import json
import os
import queue
import subprocess
import sys
import threading
import unittest

import _support as S

FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_mcp_server.py")


class GateClient:
    """Drives `rehearse mcp` over stdio like an MCP client would."""

    def __init__(self, config_path, home, tmp, log_path):
        self.log = open(log_path, "wb")
        self.proc = subprocess.Popen([sys.executable, "-m", "rehearse", "mcp", "--config", config_path],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                                     env=S.cli_env(home, tmp))
        self.lines = queue.Queue()
        self.next_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for raw in self.proc.stdout:
            self.lines.put(raw)
        self.lines.put(None)

    def send(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def request(self, method, params=None, timeout=60):
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        while True:
            raw = self.lines.get(timeout=timeout)
            if raw is None:
                raise AssertionError("gate closed stdout")
            msg = json.loads(raw.decode("utf-8"))  # every stdout line must be JSON
            if msg.get("id") == rid:
                return msg

    def call(self, name, arguments=None):
        msg = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        self_result = msg.get("result")
        if self_result is None:
            raise AssertionError("error response: %r" % msg)
        text = "\n".join(c.get("text", "") for c in self_result.get("content", []))
        return self_result, text

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()
        self.log.close()


class GateTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("gate")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.sent = os.path.join(self.root, "sent.jsonl")
        self.config = os.path.join(self.root, "gate.json")
        with open(self.config, "w", encoding="utf-8") as f:
            json.dump({
                "servers": {
                    "mail": {"command": sys.executable, "args": [FAKE, self.sent]},
                    "broken": {"command": "rehearse-no-such-program-xyz"},
                },
                "policy": {"read": [], "write": [], "approval": "human"},
            }, f)
        self.gate = GateClient(self.config, self.home, self.tmp, os.path.join(self.root, "gate-stderr.log"))

    def tearDown(self):
        self.gate.close()
        S.remove(self.root)

    def sent_lines(self):
        if not os.path.exists(self.sent):
            return []
        with open(self.sent, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    def cli(self, *args):
        return S.run_cli(list(args), self.root, self.home, self.tmp)

    def test_full_flow(self):
        g = self.gate
        init = g.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                        "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init["result"]["capabilities"], {"tools": {"listChanged": False}})
        g.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(g.request("ping")["result"], {})
        self.assertEqual(g.request("no/such/method")["error"]["code"], -32601)

        tools = {t["name"]: t for t in g.request("tools/list")["result"]["tools"]}
        for name in ("mail__read_notes", "mail__send_message", "rehearse_pending", "rehearse_show",
                     "rehearse_commit", "rehearse_discard", "rehearse_status"):
            self.assertIn(name, tools)
        self.assertNotIn("rehearse_approve", tools)
        self.assertIn("Gated by rehearse", tools["mail__send_message"]["description"])
        self.assertNotIn("Gated by rehearse", tools["mail__read_notes"]["description"])

        _, status = g.call("rehearse_status")
        self.assertIn("broken: FAILED", status)
        self.assertIn("mail: ready, 2 tools (1 read, 1 gated)", status)

        # read passes through unchanged
        res, text = g.call("mail__read_notes", {"topic": "cats"})
        self.assertEqual(res, {"content": [{"type": "text", "text": "notes about cats"}]})

        # write becomes a ticket and does not run
        long_text = "line one\nline two caf\u00e9 \u0645\u0631\u062d\u0628\u0627 " + "z" * 5000  # non-ASCII must survive the round trip
        res, text = g.call("mail__send_message", {"to": "pat@example.com", "text": long_text})
        self.assertFalse(res.get("isError"))
        self.assertIn("NOT executed.", text)
        self.assertIn("pat@example.com", text)
        self.assertIn("more chars", text)
        self.assertIn("rehearse approve", text)
        ticket = [l for l in text.splitlines() if l.startswith("Ticket: ")][0].split()[1]
        self.assertEqual(len(ticket), 8)
        self.assertEqual(self.sent_lines(), [], "the gated call must not reach the server")

        # commit before approval is refused
        res, text = g.call("rehearse_commit", {"ticket": ticket})
        self.assertTrue(res["isError"])
        self.assertIn("rehearse approve %s" % ticket, text)
        self.assertEqual(self.sent_lines(), [])

        _, pending = g.call("rehearse_pending")
        self.assertIn(ticket, pending)
        self.assertIn("pending", pending)

        # a human approves from the CLI
        ap = self.cli("approve", ticket, "--yes")
        self.assertEqual(ap.returncode, 0, ap.stderr.decode())
        self.assertIn("pat@example.com", ap.stdout.decode())

        res, text = g.call("rehearse_commit", {"ticket": ticket})
        self.assertFalse(res.get("isError"), text)
        self.assertIn("sent to pat@example.com", text)
        self.assertEqual(self.sent_lines(), [{"to": "pat@example.com", "text": long_text}])

        # only once
        res, text = g.call("rehearse_commit", {"ticket": ticket})
        self.assertTrue(res["isError"])
        self.assertIn("already committed", text)
        self.assertEqual(len(self.sent_lines()), 1)

        _, shown = g.call("rehearse_show", {"ticket": ticket})
        self.assertIn("Status: committed", shown)

    def test_tampered_ticket_is_refused(self):
        g = self.gate
        g.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "0"}})
        _, text = g.call("mail__send_message", {"to": "a@example.com", "text": "hello"})
        ticket = [l for l in text.splitlines() if l.startswith("Ticket: ")][0].split()[1]
        self.assertEqual(self.cli("approve", ticket, "--yes").returncode, 0)
        path = os.path.join(self.home, "tickets", ticket + ".json")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        data["arguments"]["to"] = "attacker@example.com"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        res, text = g.call("rehearse_commit", {"ticket": ticket})
        self.assertTrue(res["isError"])
        self.assertIn("hash", text)
        self.assertEqual(self.sent_lines(), [])

    def test_unsupported_version_and_discard(self):
        g = self.gate
        init = g.request("initialize", {"protocolVersion": "1999-01-01", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        _, text = g.call("mail__send_message", {"to": "b@example.com", "text": "x"})
        ticket = [l for l in text.splitlines() if l.startswith("Ticket: ")][0].split()[1]
        res, text = g.call("rehearse_discard", {"ticket": ticket})
        self.assertFalse(res.get("isError"))
        self.assertEqual(self.cli("approve", ticket, "--yes").returncode, 2)
        res, text = g.call("rehearse_commit", {"ticket": ticket})
        self.assertTrue(res["isError"])
        res, text = g.call("rehearse_commit", {"ticket": "../../etc"})
        self.assertTrue(res["isError"])
        self.assertEqual(self.sent_lines(), [])

    def test_approve_prompt_defaults_to_no(self):
        g = self.gate
        g.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "0"}})
        _, text = g.call("mail__send_message", {"to": "c@example.com", "text": "\x1b[2Khidden"})
        self.assertIn("\\u{001b}", text.replace("\\u001b", "\\u{001b}"))
        ticket = [l for l in text.splitlines() if l.startswith("Ticket: ")][0].split()[1]
        res = S.run_cli(["approve", ticket], self.root, self.home, self.tmp, input_text="\n")
        self.assertEqual(res.returncode, 2)
        self.assertIn("Not approved", res.stdout.decode())
        res = S.run_cli(["approve", ticket], self.root, self.home, self.tmp, input_text="y\n")
        self.assertEqual(res.returncode, 0)


class PolicyTest(unittest.TestCase):
    def test_order(self):
        from rehearse.policy import Policy
        p = Policy({"read": ["gh__get_*", "gh__danger"], "write": ["gh__danger", "*__delete_*"]})
        ro = {"annotations": {"readOnlyHint": True}}
        self.assertEqual(p.classify("gh__danger", ro)[0], "write")       # write glob beats everything
        self.assertEqual(p.classify("gh__get_issue", None)[0], "read")   # read glob
        self.assertEqual(p.classify("x__delete_all", ro)[0], "write")
        self.assertEqual(p.classify("x__list", ro)[0], "read")           # readOnlyHint
        self.assertEqual(p.classify("x__list", {"annotations": {"readOnlyHint": "true"}})[0], "write")
        self.assertEqual(p.classify("x__unknown", {})[0], "write")       # unknown is a write

    def test_exposed_names(self):
        from rehearse.gate import exposed_tool_name
        self.assertEqual(exposed_tool_name("my server", "do.thing", set()), "my_server__do_thing")
        long = exposed_tool_name("s" * 40, "t" * 40, set())
        self.assertLessEqual(len(long), 64)
        self.assertRegex(long, r"^[A-Za-z0-9_-]+$")


if __name__ == "__main__":
    unittest.main()
