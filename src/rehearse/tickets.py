"""Tickets: stored, not-yet-executed MCP tool calls waiting for a human decision.

Status flow: pending -> approved -> committing -> committed | failed
             pending/approved -> discarded
A ticket runs at most once. Its hash binds it to (server, tool, arguments).
"""

import hashlib
import json
import os
import re
import secrets
import unicodedata

from .paths import now_iso, read_json, tickets_dir, write_json_atomic

ID_RE = re.compile(r"^[0-9a-f]{8}$")
PREVIEW_LIMIT = 4000


class TicketError(Exception):
    pass


def valid_id(ticket_id):
    return isinstance(ticket_id, str) and bool(ID_RE.match(ticket_id))


def call_hash(server, tool, arguments):
    canonical = json.dumps({"server": server, "tool": tool, "arguments": arguments},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _path(ticket_id, folder=None):
    if not valid_id(ticket_id):
        raise TicketError("not a ticket id: %r (expected 8 hex characters)" % (ticket_id,))
    return os.path.join(folder or tickets_dir(), ticket_id + ".json")


def create(server, tool, exposed_name, arguments, folder=None):
    folder = folder or tickets_dir()
    os.makedirs(folder, exist_ok=True)
    while True:
        tid = secrets.token_hex(4)
        path = _path(tid, folder)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            continue
        os.close(fd)
        break
    ticket = {
        "id": tid,
        "server": server,
        "tool": tool,
        "exposed_name": exposed_name,
        "arguments": arguments,
        "hash": call_hash(server, tool, arguments),
        "created": now_iso(),
        "status": "pending",
    }
    write_json_atomic(path, ticket)
    return ticket


def load(ticket_id, folder=None):
    path = _path(ticket_id, folder)
    if not os.path.exists(path):
        raise TicketError("no ticket %s" % ticket_id)
    try:
        return read_json(path)
    except ValueError as exc:
        raise TicketError("ticket %s is not valid JSON: %s" % (ticket_id, exc))


def save(ticket, folder=None):
    write_json_atomic(_path(ticket["id"], folder), ticket)


def list_all(folder=None):
    folder = folder or tickets_dir()
    out = []
    if not os.path.isdir(folder):
        return out
    for name in os.listdir(folder):
        if name.endswith(".json") and valid_id(name[:-5]):
            try:
                out.append(read_json(os.path.join(folder, name)))
            except (OSError, ValueError):
                continue
    out.sort(key=lambda t: t.get("created", ""))
    return out


def hash_ok(ticket):
    """True if the stored call still matches the hash taken at creation (and at approval)."""
    try:
        h = call_hash(ticket["server"], ticket["tool"], ticket["arguments"])
    except (KeyError, TypeError):
        return False
    if h != ticket.get("hash"):
        return False
    if ticket.get("status") in ("approved", "committing", "committed") and h != ticket.get("approved_hash"):
        return False
    return True


class CommitLock:
    """Cross-process lock so two commits of the same ticket cannot overlap."""

    def __init__(self, ticket_id, folder=None):
        self.path = _path(ticket_id, folder) + ".lock"
        self.fd = None

    def __enter__(self):
        try:
            self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            raise TicketError("this ticket is already being committed (lock file %s)" % self.path)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        try:
            os.remove(self.path)
        except OSError:
            pass
        return False


# ----------------------------------------------------------------------------- preview

def visible(text):
    """Make control and format characters (ANSI escapes, bidi overrides, zero-width) visible."""
    out = []
    for ch in text:
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
            out.append("\\u{%04x}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def _cut(s, limit):
    if limit is None or len(s) <= limit:
        return s
    return s[:limit] + "... %d more chars" % (len(s) - limit)


def _cut_strings(value, limit):
    if isinstance(value, str):
        return _cut(value, limit)
    if isinstance(value, list):
        return [_cut_strings(v, limit) for v in value]
    if isinstance(value, dict):
        return {k: _cut_strings(v, limit) for k, v in value.items()}
    return value


def render_arguments(arguments, limit=PREVIEW_LIMIT):
    lines = []
    if not arguments:
        return ["  (no arguments)"]
    for key, value in arguments.items():
        if isinstance(value, str):
            if "\n" not in value and len(value) <= 100:
                lines.append("  %s: %s" % (visible(key), visible(json.dumps(value, ensure_ascii=False))))
            else:
                lines.append("  %s: (text, %d chars)" % (visible(key), len(value)))
                for line in visible(_cut(value, limit)).split("\n"):
                    lines.append("    | " + line)
        else:
            dumped = json.dumps(_cut_strings(value, limit), indent=2, ensure_ascii=False)
            dumped_lines = visible(dumped).split("\n")
            lines.append("  %s: %s" % (visible(key), dumped_lines[0]))
            lines.extend("  " + l for l in dumped_lines[1:])
    return lines


def preview(ticket, full=False):
    """Readable description of the stored call. full=True never shortens strings (for humans approving)."""
    limit = None if full else PREVIEW_LIMIT
    lines = [
        "Server: %s" % visible(str(ticket.get("server"))),
        "Tool:   %s   (exposed as %s)" % (visible(str(ticket.get("tool"))), visible(str(ticket.get("exposed_name")))),
        "Arguments:",
    ]
    args = ticket.get("arguments")
    if isinstance(args, dict):
        lines.extend(render_arguments(args, limit))
    else:
        lines.append("  " + visible(json.dumps(args, ensure_ascii=False)))
    return "\n".join(lines)


def summary_line(t):
    return "%s  %-10s  %s  %s/%s" % (t.get("id"), t.get("status"), t.get("created", ""), t.get("server"), t.get("tool"))
