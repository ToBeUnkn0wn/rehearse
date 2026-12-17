"""A tiny stdio MCP server used by the gate tests.

Tools:
  read_notes    annotated readOnlyHint=true, returns fixed text
  send_message  NOT annotated; appends one JSON line to the file given as argv[1] when really called

tools/list is split over two pages (nextCursor) so the gate's pagination is exercised.
"""

import json
import sys

OUT = sys.argv[1]

# MCP stdio is UTF-8; on Windows the default would be the local code page.
sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")

READ = {
    "name": "read_notes",
    "description": "Read the notes.",
    "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}},
    "annotations": {"readOnlyHint": True},
}
SEND = {
    "name": "send_message",
    "description": "Send a message to someone.",
    "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "text": {"type": "string"}},
                    "required": ["to", "text"]},
}


def reply(mid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if mid is None:
        continue  # notification
    if method == "initialize":
        reply(mid, {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake", "version": "1"}})
    elif method == "ping":
        reply(mid, {})
    elif method == "tools/list":
        cursor = (msg.get("params") or {}).get("cursor")
        if cursor is None:
            reply(mid, {"tools": [READ], "nextCursor": "page2"})
        else:
            reply(mid, {"tools": [SEND]})
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        if name == "read_notes":
            reply(mid, {"content": [{"type": "text", "text": "notes about %s" % args.get("topic", "nothing")}]})
        elif name == "send_message":
            with open(OUT, "a", encoding="utf-8") as f:
                f.write(json.dumps(args, sort_keys=True) + "\n")
            reply(mid, {"content": [{"type": "text", "text": "sent to %s" % args.get("to")}]})
        else:
            reply(mid, error={"code": -32602, "message": "unknown tool"})
    else:
        reply(mid, error={"code": -32601, "message": "no"})
