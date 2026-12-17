"""MCP gate: a stdio MCP server in front of other stdio MCP servers.

Read tools pass through. Write tools (anything not known to be a read) are not
executed: the call becomes a ticket that a human approves from a terminal, and
only then can `rehearse_commit` run it, exactly once.

Protocol: newline-delimited JSON-RPC 2.0 on stdin/stdout. Logs go to stderr only.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading

from . import __version__, procutil, tickets
from .paths import now_iso, tickets_dir
from .policy import Policy

SUPPORTED_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
LATEST_VERSION = "2025-06-18"
DEFAULT_CALL_TIMEOUT = 120.0
DEFAULT_STARTUP_TIMEOUT = 60.0
GATED_NOTE = "Gated by rehearse: calling this does not execute it; it returns a preview and a ticket."
NAME_OK = re.compile(r"[^A-Za-z0-9_-]")


def log(msg):
    sys.stderr.write("[rehearse gate] %s\n" % msg)
    sys.stderr.flush()


class RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_json(self):
        err = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


class DownstreamError(Exception):
    pass


class DownstreamTimeout(DownstreamError):
    pass


def exposed_tool_name(server, tool, taken):
    name = NAME_OK.sub("_", "%s__%s" % (server, tool))
    if len(name) > 64 or name in taken:
        digest = hashlib.sha256(("%s\x00%s" % (server, tool)).encode("utf-8")).hexdigest()[:8]
        name = name[:55] + "_" + digest
    return name


# ----------------------------------------------------------------------------- downstream

class Downstream:
    """One downstream MCP server spoken to over its stdin/stdout."""

    def __init__(self, name, spec):
        self.name = name
        self.spec = spec
        self.proc = None
        self.state = "starting"
        self.error = None
        self.tools = []
        self.server_info = None
        self.call_timeout = float(spec.get("timeout", DEFAULT_CALL_TIMEOUT))
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending = {}
        self._next_id = 0

    # -- process

    def start(self, startup_timeout):
        try:
            command = self.spec.get("command")
            if not command:
                raise DownstreamError("no command in config")
            args = [str(a) for a in self.spec.get("args", [])]
            env = dict(os.environ)
            env.update({str(k): str(v) for k, v in (self.spec.get("env") or {}).items()})
            exe = shutil.which(command, path=env.get("PATH")) or command
            self.proc = subprocess.Popen(
                [exe] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
                cwd=self.spec.get("cwd") or None, env=env, **procutil.new_group_kwargs())
            threading.Thread(target=self._reader, name="rehearse-ds-" + self.name, daemon=True).start()
            init = self.request("initialize", {
                "protocolVersion": LATEST_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "rehearse-gate", "version": __version__},
            }, timeout=startup_timeout)
            self.server_info = init.get("serverInfo")
            self.notify("notifications/initialized")
            tools, cursor, pages = [], None, 0
            while True:
                res = self.request("tools/list", {"cursor": cursor} if cursor else {}, timeout=startup_timeout)
                tools.extend(t for t in res.get("tools", []) if isinstance(t, dict) and t.get("name"))
                cursor = res.get("nextCursor")
                pages += 1
                if not cursor or pages > 1000:
                    break
            self.tools = tools
            self.state = "ready"
            log("%s: ready, %d tools" % (self.name, len(tools)))
        except Exception as exc:  # any failure: keep serving the other servers
            self.state = "failed"
            self.error = "%s: %s" % (type(exc).__name__, exc)
            log("%s: FAILED to start: %s" % (self.name, self.error))
            self.stop()

    def stop(self):
        proc = self.proc
        if proc is None:
            return
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            procutil.kill_tree(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if self.state == "ready":
            self.state = "stopped"

    # -- I/O

    def _send(self, msg):
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        with self._write_lock:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self._send(msg)
        except OSError:
            pass

    def request(self, method, params, timeout=None):
        if self.proc is None or self.proc.poll() is not None:
            raise DownstreamError("server %s is not running" % self.name)
        with self._lock:
            self._next_id += 1
            rid = self._next_id
            slot = {"event": threading.Event(), "msg": None}
            self._pending[rid] = slot
        try:
            self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        except OSError as exc:
            with self._lock:
                self._pending.pop(rid, None)
            raise DownstreamError("cannot write to %s: %s" % (self.name, exc))
        timeout = self.call_timeout if timeout is None else timeout
        if not slot["event"].wait(timeout):
            with self._lock:
                self._pending.pop(rid, None)
            self.notify("notifications/cancelled", {"requestId": rid, "reason": "timeout in rehearse gate"})
            raise DownstreamTimeout("%s did not answer %s within %.0f s" % (self.name, method, timeout))
        msg = slot["msg"]
        if msg is None:
            raise DownstreamError("server %s exited before answering" % self.name)
        if "error" in msg:
            err = msg["error"] if isinstance(msg["error"], dict) else {"code": -32603, "message": str(msg["error"])}
            raise RpcError(err.get("code", -32603), err.get("message", "error"), err.get("data"))
        result = msg.get("result")
        return result if isinstance(result, dict) else {}

    def _reader(self):
        stream = self.proc.stdout
        try:
            for raw in stream:
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except ValueError:
                    log("%s: ignoring non-JSON output line" % self.name)
                    continue
                for m in (msg if isinstance(msg, list) else [msg]):
                    if isinstance(m, dict):
                        self._dispatch(m)
        except (OSError, ValueError):
            pass
        with self._lock:
            pending, self._pending = self._pending, {}
        for slot in pending.values():
            slot["event"].set()
        if self.state == "ready":
            self.state = "exited"
            log("%s: exited" % self.name)

    def _dispatch(self, m):
        if "id" in m and ("result" in m or "error" in m) and "method" not in m:
            with self._lock:
                slot = self._pending.pop(m["id"], None)
            if slot is not None:
                slot["msg"] = m
                slot["event"].set()
            return
        if "method" in m and "id" in m:  # a request from the downstream to us
            if m["method"] == "ping":
                reply = {"jsonrpc": "2.0", "id": m["id"], "result": {}}
            else:
                reply = {"jsonrpc": "2.0", "id": m["id"],
                         "error": {"code": -32601, "message": "rehearse gate does not support %s" % m["method"]}}
            try:
                self._send(reply)
            except OSError:
                pass


# ----------------------------------------------------------------------------- gate

OWN_TOOLS = [
    {
        "name": "rehearse_pending",
        "description": "List rehearse tickets (gated tool calls) and their status.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "rehearse_show",
        "description": "Show one ticket: the stored call, its status and, once committed, the result.",
        "inputSchema": {"type": "object", "properties": {"ticket": {"type": "string"}}, "required": ["ticket"]},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "rehearse_commit",
        "description": "Run a ticket's stored call once, exactly as stored. Only works after a human approved it "
                       "with `rehearse approve <id>` in a terminal.",
        "inputSchema": {"type": "object", "properties": {"ticket": {"type": "string"}}, "required": ["ticket"]},
    },
    {
        "name": "rehearse_discard",
        "description": "Discard a ticket so it can never run.",
        "inputSchema": {"type": "object", "properties": {"ticket": {"type": "string"}}, "required": ["ticket"]},
        "annotations": {"destructiveHint": False},
    },
    {
        "name": "rehearse_status",
        "description": "Status of the rehearse gate: downstream servers, policy and where tickets are kept.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
]
OWN_NAMES = {t["name"] for t in OWN_TOOLS}


def text_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class Gate:
    def __init__(self, config, ticket_folder=None):
        servers = config.get("servers")
        if not isinstance(servers, dict) or not servers:
            raise ValueError('config needs a "servers" object with at least one server')
        self.policy = Policy(config.get("policy"))
        self.ticket_folder = ticket_folder or tickets_dir()
        self.startup_timeout = float(config.get("startup_timeout", DEFAULT_STARTUP_TIMEOUT))
        self.downstreams = {name: Downstream(name, spec or {}) for name, spec in servers.items()}
        self._threads = []
        self._map = None
        self._map_lock = threading.Lock()
        self._out = None
        self._out_lock = threading.Lock()
        self._workers = []

    # -- startup

    def start_downstreams(self):
        for ds in self.downstreams.values():
            t = threading.Thread(target=ds.start, args=(self.startup_timeout,), daemon=True)
            t.start()
            self._threads.append(t)
        if self.policy.approval == "agent":
            log('WARNING: policy.approval is "agent": rehearse_commit runs tickets WITHOUT human approval')

    def _wait_ready(self):
        for t in self._threads:
            t.join(self.startup_timeout + 5)

    def tool_map(self):
        """exposed name -> (server, tool name, tool def, kind, reason)"""
        with self._map_lock:
            if self._map is not None:
                return self._map
            self._wait_ready()
            mapping = {}
            for sname, ds in self.downstreams.items():
                if ds.state != "ready":
                    continue
                for tool in ds.tools:
                    name = exposed_tool_name(sname, tool["name"], set(mapping) | OWN_NAMES)
                    kind, reason = self.policy.classify(name, tool)
                    mapping[name] = (sname, tool["name"], tool, kind, reason)
            self._map = mapping
            return mapping

    # -- MCP methods

    def handle(self, msg):
        """Handle one JSON-RPC message. Returns a response dict, or None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "method" not in msg and ("result" in msg or "error" in msg):
                return None  # a response to something we never asked: ignore
            return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                    "error": {"code": -32600, "message": "Invalid Request"}}
        method = msg["method"]
        is_request = "id" in msg
        params = msg.get("params") or {}
        if not is_request:
            return None  # notifications/initialized, notifications/cancelled, ...
        try:
            if method == "initialize":
                result = self.initialize(params)
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = self.list_tools()
            elif method == "tools/call":
                result = self.call_tool(params)
            else:
                raise RpcError(-32601, "Method not found: %s" % method)
        except RpcError as exc:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": exc.to_json()}
        except Exception as exc:  # never crash the gate on one bad call
            log("internal error in %s: %s: %s" % (method, type(exc).__name__, exc))
            return {"jsonrpc": "2.0", "id": msg["id"],
                    "error": {"code": -32603, "message": "Internal error: %s" % exc}}
        return {"jsonrpc": "2.0", "id": msg["id"], "result": result}

    def initialize(self, params):
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_VERSIONS else LATEST_VERSION
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "rehearse", "version": __version__},
            "instructions": "Tools marked 'Gated by rehearse' are not executed when called: they return a preview "
                            "and a ticket. A human approves tickets in a terminal; then rehearse_commit runs it once.",
        }

    def list_tools(self):
        tools = []
        for name, (sname, tname, tdef, kind, _reason) in self.tool_map().items():
            t = {"name": name, "inputSchema": tdef.get("inputSchema") or {"type": "object"}}
            if tdef.get("title"):
                t["title"] = tdef["title"]
            desc = tdef.get("description") or ""
            if kind == "write":
                desc = (desc + "\n\n" if desc else "") + GATED_NOTE
            elif tdef.get("outputSchema"):
                # a gated call returns a ticket, not the tool's structured output, so only reads keep it
                t["outputSchema"] = tdef["outputSchema"]
            t["description"] = desc
            if tdef.get("annotations"):
                t["annotations"] = tdef["annotations"]
            tools.append(t)
        tools.extend(OWN_TOOLS)
        return {"tools": tools}

    def call_tool(self, params):
        if not isinstance(params, dict):
            raise RpcError(-32602, "params must be an object")
        name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise RpcError(-32602, "arguments must be an object")
        if name in OWN_NAMES:
            return self.own_tool(name, args)
        entry = self.tool_map().get(name)
        if entry is None:
            raise RpcError(-32602, "Unknown tool: %s" % name)
        sname, tname, _tdef, kind, reason = entry
        ds = self.downstreams[sname]
        if kind == "read":
            try:
                return ds.request("tools/call", {"name": tname, "arguments": args})
            except RpcError:
                raise
            except DownstreamError as exc:
                return text_result("rehearse: %s" % exc, is_error=True)
        ticket = tickets.create(sname, tname, name, args, self.ticket_folder)
        log("gated %s -> ticket %s" % (name, ticket["id"]))
        how = ("A human must approve it in a terminal:\n  rehearse approve %s\n"
               "Then call rehearse_commit with {\"ticket\": \"%s\"} to run it once, exactly as shown."
               % (ticket["id"], ticket["id"]))
        if self.policy.approval == "agent":
            how = ("policy.approval is \"agent\": rehearse_commit with {\"ticket\": \"%s\"} runs it without "
                   "human approval." % ticket["id"])
        text = "\n".join([
            "rehearse preview of a gated tool call (%s)." % reason,
            "",
            tickets.preview(ticket),
            "",
            "NOT executed.",
            "Ticket: %s" % ticket["id"],
            how,
        ])
        return text_result(text)

    # -- own tools

    def own_tool(self, name, args):
        if name == "rehearse_status":
            return text_result(self.status_text())
        if name == "rehearse_pending":
            items = tickets.list_all(self.ticket_folder)
            if not items:
                return text_result("No tickets.")
            return text_result("id        status      created                    server/tool\n" +
                               "\n".join(tickets.summary_line(t) for t in items))
        tid = args.get("ticket")
        if not tickets.valid_id(tid):
            return text_result("rehearse: give {\"ticket\": \"<8 hex chars>\"}", is_error=True)
        try:
            t = tickets.load(tid, self.ticket_folder)
        except tickets.TicketError as exc:
            return text_result("rehearse: %s" % exc, is_error=True)
        if name == "rehearse_show":
            lines = [tickets.preview(t), "", "Status: %s" % t.get("status"), "Created: %s" % t.get("created")]
            for key in ("approved_at", "committed_at", "discarded_at"):
                if t.get(key):
                    lines.append("%s: %s" % (key.replace("_", " ").capitalize(), t[key]))
            if t.get("error"):
                lines.append("Error: %s" % t["error"])
            if t.get("result") is not None:
                lines.append("Result: %s" % json.dumps(t["result"], ensure_ascii=False)[:8000])
            return text_result("\n".join(lines))
        if name == "rehearse_discard":
            try:
                tickets.discard(tid, self.ticket_folder)
            except tickets.TicketError as exc:
                return text_result("rehearse: %s" % exc, is_error=True)
            return text_result("Ticket %s discarded. It will never run." % tid)
        if name == "rehearse_commit":
            return self.commit(tid)
        raise RpcError(-32602, "Unknown tool: %s" % name)

    def commit(self, tid):
        try:
            with tickets.CommitLock(tid, self.ticket_folder):
                t = tickets.load(tid, self.ticket_folder)
                status = t.get("status")
                if status == "committed":
                    return text_result("rehearse: ticket %s was already committed at %s. A ticket runs once."
                                       % (tid, t.get("committed_at")), is_error=True)
                if status == "committing":
                    return text_result(
                        "rehearse: ticket %s is committing: an earlier commit was interrupted, so the call may or "
                        "may not have run on the server. It will not be sent again. `rehearse discard %s` closes "
                        "it." % (tid, tid), is_error=True)
                if status in ("failed", "discarded"):
                    return text_result("rehearse: ticket %s is %s and cannot be committed." % (tid, status),
                                       is_error=True)
                if status != "approved":
                    if self.policy.approval != "agent" or status != "pending":
                        return text_result(
                            "rehearse: ticket %s is %s, not approved. A human must run `rehearse approve %s` in a "
                            "terminal first. There is no MCP tool that approves." % (tid, status, tid),
                            is_error=True)
                if not tickets.hash_ok(t):
                    return text_result(
                        "rehearse: ticket %s does not match its hash: the stored call was changed after it was "
                        "created or approved. Refusing to run it." % tid, is_error=True)
                ds = self.downstreams.get(t["server"])
                if ds is None or ds.state != "ready":
                    return text_result("rehearse: server %s is not available (%s); the ticket was not run and "
                                       "stays %s." % (t["server"], ds.state if ds else "not configured", status),
                                       is_error=True)
                t["status"] = "committing"
                t["commit_started_at"] = now_iso()
                tickets.save(t, self.ticket_folder)
                try:
                    result = ds.request("tools/call", {"name": t["tool"], "arguments": t["arguments"]})
                except RpcError as exc:
                    t.update(status="failed", error="downstream error %s: %s" % (exc.code, exc.message),
                             committed_at=now_iso())
                    tickets.save(t, self.ticket_folder)
                    return text_result("rehearse: ticket %s was sent once and the server returned an error: %s"
                                       % (tid, exc.message), is_error=True)
                except DownstreamError as exc:
                    t.update(status="failed", committed_at=now_iso(),
                             error="%s (the call may or may not have run on the server)" % exc)
                    tickets.save(t, self.ticket_folder)
                    return text_result("rehearse: ticket %s failed: %s" % (tid, t["error"]), is_error=True)
                t.update(status="committed", committed_at=now_iso(), result=result)
                tickets.save(t, self.ticket_folder)
                log("committed ticket %s (%s/%s)" % (tid, t["server"], t["tool"]))
                out = dict(result)
                content = list(result.get("content") or [])
                out["content"] = [{"type": "text", "text": "rehearse: ticket %s committed (sent once)." % tid}] + content
                return out
        except tickets.TicketError as exc:
            return text_result("rehearse: %s" % exc, is_error=True)

    def status_text(self):
        lines = ["rehearse gate %s" % __version__,
                 "Tickets folder: %s" % self.ticket_folder,
                 "Approval: %s" % ("human (a person runs `rehearse approve <id>`)" if self.policy.approval == "human"
                                   else "agent (UNSAFE: rehearse_commit needs no human approval)"),
                 "Policy write globs: %s" % (self.policy.write or "none"),
                 "Policy read globs: %s" % (self.policy.read or "none"),
                 "Servers:"]
        mapping = self.tool_map()
        for sname, ds in self.downstreams.items():
            if ds.state in ("ready", "exited", "stopped"):
                kinds = [v[3] for v in mapping.values() if v[0] == sname]
                lines.append("  %s: %s, %d tools (%d read, %d gated)" % (
                    sname, ds.state, len(kinds), kinds.count("read"), kinds.count("write")))
            else:
                lines.append("  %s: %s%s" % (sname, ds.state.upper(), (" to start: " + ds.error) if ds.error else ""))
        return "\n".join(lines)

    # -- serving

    def _write(self, obj):
        data = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        with self._out_lock:
            self._out.write(data)
            self._out.flush()

    def _handle_and_reply(self, msg):
        if isinstance(msg, list):
            replies = [r for r in (self.handle(m) for m in msg) if r is not None]
            if replies:
                self._write(replies)
            elif not msg:
                self._write({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            return
        reply = self.handle(msg)
        if reply is not None:
            self._write(reply)

    def serve(self, instream, outstream):
        self._out = outstream
        self.start_downstreams()
        for raw in instream:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
            except ValueError:
                self._write({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            slow = isinstance(msg, list) or (isinstance(msg, dict) and msg.get("method") in ("tools/call", "tools/list"))
            if slow:
                w = threading.Thread(target=self._handle_and_reply, args=(msg,), daemon=True)
                w.start()
                self._workers.append(w)
                self._workers = [x for x in self._workers if x.is_alive()]
            else:
                self._handle_and_reply(msg)
        for w in self._workers:
            w.join(10)
        self.shutdown()

    def shutdown(self):
        for ds in self.downstreams.values():
            ds.stop()


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def run_gate(config_path):
    out = sys.stdout.buffer
    sys.stdout = sys.stderr  # nothing but protocol JSON may reach the real stdout
    config = load_config(config_path)
    gate = Gate(config)
    log("tickets in %s" % gate.ticket_folder)
    try:
        gate.serve(sys.stdin.buffer, out)
    except KeyboardInterrupt:
        gate.shutdown()
    return 0
