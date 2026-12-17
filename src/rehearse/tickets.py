"""Tickets: stored, not-yet-executed MCP tool calls waiting for a human decision.

Status flow: pending -> approved -> committing -> committed | failed
             pending/approved -> discarded
             committing (its commit was interrupted: stale lock) -> discarded
A ticket runs at most once. Its hash binds it to (server, tool, arguments).
"""

import hashlib
import json
import os
import re
import secrets
import socket
import time

from . import procutil, term
from .paths import (PRIVATE_FILE_MODE, home_root, make_private_dir, now_iso, read_json, tickets_dir,
                    write_json_atomic)

ID_RE = re.compile(r"^[0-9a-f]{8}$")
PREVIEW_LIMIT = 4000
KEY_LIMIT = 200          # longest argument name shown before it is cut (and marked)
SUMMARY_LIMIT = 160      # longest value shown in the one-line summary above the approval prompt
STALE_LOCK_SECONDS = 24 * 3600  # a commit lock this old is stale even if its process id was reused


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
    if folder is None and not os.path.isdir(home_root()):
        make_private_dir(home_root())
    folder = folder or tickets_dir()
    make_private_dir(folder)
    while True:
        tid = secrets.token_hex(4)
        path = _path(tid, folder)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, PRIVATE_FILE_MODE)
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


def _lock_path(ticket_id, folder=None):
    return _path(ticket_id, folder) + ".lock"


def lock_state(ticket_id, folder=None):
    """None (no lock), "active" or "stale".

    A lock is stale when the process that took it is gone (same machine) or it is older than
    STALE_LOCK_SECONDS. Locks written by rehearse 0.1.0 are empty: only their age counts.
    """
    path = _lock_path(ticket_id, folder)
    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return None
    if age > STALE_LOCK_SECONDS:
        return "stale"
    try:
        with open(path, "r", encoding="utf-8") as f:
            info = json.load(f)
    except (OSError, ValueError):
        return "active"
    if not isinstance(info, dict):
        return "active"
    if info.get("host") == socket.gethostname() and not procutil.pid_alive(info.get("pid")):
        return "stale"
    return "active"


class CommitLock:
    """Cross-process lock so a commit and another commit or discard of the same ticket cannot overlap.

    The lock file records the process id and host, so a lock left behind by a gate that died during a
    commit is recognised as stale and taken over.
    """

    def __init__(self, ticket_id, folder=None):
        self.path = _lock_path(ticket_id, folder)
        self.ticket_id = ticket_id
        self.folder = folder
        self.fd = None
        self.took_over_stale = False

    def _take(self):
        self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, PRIVATE_FILE_MODE)
        info = {"pid": os.getpid(), "host": socket.gethostname(), "created": now_iso()}
        os.write(self.fd, json.dumps(info).encode("utf-8"))

    def __enter__(self):
        try:
            self._take()
        except FileExistsError:
            if lock_state(self.ticket_id, self.folder) != "stale":
                raise TicketError("this ticket is being committed right now (lock file %s)" % self.path)
            try:
                os.remove(self.path)
            except OSError:
                pass
            try:
                self._take()
            except FileExistsError:
                raise TicketError("this ticket is being committed right now (lock file %s)" % self.path)
            self.took_over_stale = True
        return self

    def __exit__(self, *exc):
        os.close(self.fd)
        try:
            os.remove(self.path)
        except OSError:
            pass
        return False


def discard(ticket_id, folder=None):
    """Discard a ticket under the commit lock. Returns the saved ticket; raises TicketError if not allowed.

    pending and approved tickets can be discarded. A "committing" ticket can be discarded only when its
    commit was interrupted (the lock is gone or stale): the call may or may not have reached the server,
    and the ticket is closed so it can never run again.
    """
    with CommitLock(ticket_id, folder) as lock:
        t = load(ticket_id, folder)
        status = t.get("status")
        if status == "committing":
            t["error"] = ("the commit was interrupted (the gate stopped during the call%s); the call may or may "
                          "not have run on the server" % (", stale lock taken over" if lock.took_over_stale else ""))
        elif status not in ("pending", "approved"):
            raise TicketError("ticket %s is %s and cannot be discarded" % (ticket_id, status))
        t["status"] = "discarded"
        t["discarded_at"] = now_iso()
        save(t, folder)
        return t


# ----------------------------------------------------------------------------- preview

visible = term.visible  # kept for callers of rehearse 0.1.0


def _key(key):
    """An argument name on one line: newlines and control characters escaped, long names cut."""
    return term.one_line(key, KEY_LIMIT)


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
                lines.append("  %s: %s" % (_key(key), visible(json.dumps(value, ensure_ascii=False))))
            else:
                lines.append("  %s: (text, %d chars)" % (_key(key), len(value)))
                for line in visible(_cut(value, limit)).split("\n"):
                    lines.append("    | " + line)
        else:
            dumped = json.dumps(_cut_strings(value, limit), indent=2, ensure_ascii=False)
            dumped_lines = visible(dumped).split("\n")
            lines.append("  %s: %s" % (_key(key), dumped_lines[0]))
            lines.extend("  " + l for l in dumped_lines[1:])
    return lines


def summary_lines(ticket):
    """One line per argument, newlines and control characters escaped, for just above the approval prompt.

    Nothing an argument contains can add a line here, so the real fields cannot be pushed out of view by
    a value or a key that looks like a preview.
    """
    args = ticket.get("arguments")
    lines = ["Summary of %s/%s, %s" % (
        term.one_line(ticket.get("server"), KEY_LIMIT), term.one_line(ticket.get("tool"), KEY_LIMIT),
        "%d argument(s), one line each (long values are cut here, not above):" % len(args)
        if isinstance(args, dict) else "arguments:")]
    if isinstance(args, dict):
        for key, value in args.items():
            text = json.dumps(value, ensure_ascii=False)
            lines.append("  = %s: %s" % (_key(json.dumps(key, ensure_ascii=False)), term.one_line(text, SUMMARY_LIMIT)))
    else:
        lines.append("  = " + term.one_line(json.dumps(args, ensure_ascii=False), SUMMARY_LIMIT))
    return lines


def preview(ticket, full=False):
    """Readable description of the stored call. full=True never shortens strings (for humans approving)."""
    limit = None if full else PREVIEW_LIMIT
    lines = [
        "Server: %s" % term.one_line(ticket.get("server"), KEY_LIMIT),
        "Tool:   %s   (exposed as %s)" % (term.one_line(ticket.get("tool"), KEY_LIMIT),
                                         term.one_line(ticket.get("exposed_name"), KEY_LIMIT)),
        "Arguments:",
    ]
    args = ticket.get("arguments")
    if isinstance(args, dict):
        lines.extend(render_arguments(args, limit))
    else:
        lines.append("  " + visible(json.dumps(args, ensure_ascii=False)))
    return "\n".join(lines)


def summary_line(t):
    return term.one_line("%s  %-10s  %s  %s/%s" % (t.get("id"), t.get("status"), t.get("created", ""),
                                                   t.get("server"), t.get("tool")))
