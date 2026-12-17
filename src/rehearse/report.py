"""Building, saving and printing run reports."""

import os
import shlex
import subprocess

from . import term
from .paths import write_json_atomic

HOME_VARS = ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP",
             "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"]


def command_line(argv, shell_string):
    if shell_string is not None:
        return shell_string
    if os.name == "nt":
        return subprocess.list2cmdline(argv)
    return shlex.join(argv)


def containment(ctx):
    """Plain statements of what this run did and did not contain. ctx is a dict built by cli.run."""
    yes, no = [], []
    yes.append("Working directory copied: yes. The command ran in %s, not in %s." % (ctx["shadow_work"], ctx["cwd"]))
    changed = ctx["real_dir_changed"]
    if changed:
        no.append("The REAL working directory CHANGED during the run (%d path(s): %s). Something wrote outside the "
                  "copy (this command through an absolute path, or another program)."
                  % (len(changed), ", ".join(changed[:10]) + (" ..." if len(changed) > 10 else "")))
    else:
        yes.append("Real working directory re-hashed after the run: unchanged (%d files checked)." % ctx["real_files_checked"])
    if ctx["excludes"]:
        no.append("Excluded paths were not copied and not checked: %s." % ", ".join(ctx["excludes"]))
    if ctx["home_redirected"]:
        yes.append("Home redirected: yes, via environment variables (%s) to %s. Programs that ask the OS for the "
                   "home folder directly still see the real one." % (", ".join(ctx["home_vars"]), ctx["home_dir"]))
    else:
        no.append("Home redirected: NO (--real-home). Writes to your home, AppData and temp folders were real.")
    mode = ctx["net_mode"]
    mode_text = {
        "capture": "capture: nothing was forwarded; every request got a fake response",
        "reads": "reads: GET/HEAD/OPTIONS were really sent to the internet; all other methods were captured",
        "block": "block: every request was refused with 403",
    }[mode]
    yes.append("HTTP(S) via proxy: mode %s. Only programs that honour HTTP_PROXY/HTTPS_PROXY go through it." % mode_text)
    if ctx["tls_visible"]:
        yes.append("TLS contents visible: yes, for programs that trust the throwaway per-run CA (offered through "
                   "%s; its private key never touched disk). CURL_HOME points at a rehearsal .curlrc (cacert, "
                   "ssl-no-revoke), so your own .curlrc is not read during the rehearsal. Programs that ignore "
                   "these or pin certificates fail their HTTPS calls instead, and that shows up as a refused "
                   "CONNECT and a warning." % ", ".join(ctx["ca_vars"]))
    else:
        no.append("TLS contents visible: no (%s). HTTPS tunnels were refused and only host:port was recorded."
                  % ctx["tls_reason"])
    no.append("Secret redaction of the command line and its output is pattern based (headers, secret-named flags "
              "and key=value pairs, Bearer/Basic tokens, URL userinfo, plus the exact values found that way). "
              "A secret printed with no recognisable context can be missed. Stored copies of changed files "
              "(kept for apply) are not redacted.")
    no.append("Writes to absolute paths outside the copy are NOT contained.")
    no.append("Programs that ignore proxy settings are NOT contained (they reach the network directly).")
    no.append("Non-HTTP network traffic is NOT contained (raw TCP/UDP, DNS lookups, ssh, database protocols).")
    no.append("Anything a child process does outside these is NOT contained (other environment variables, "
              "the registry, system services, IPC, other machines).")
    if ctx["leftovers_killed"]:
        yes.append("Processes the command left running were killed when it exited (%s). Processes started "
                   "through other services (schedulers, daemons, the OS shell) are not tracked."
                   % ("Windows job object" if os.name == "nt" else "process group"))
    else:
        no.append("Processes the command left running after it exited were NOT stopped (no job/process-group "
                  "handle in this run).")
    for note in ctx.get("git_contained", []):
        yes.append("Git: " + note)
    for note in ctx.get("git_not_contained", []):
        no.append("Git: " + note)
    for note in ctx.get("copy_notes", []):
        no.append("Copy: " + note)
    return {"contained": yes, "not_contained": no, "real_dir_unchanged": not changed}


def save(report, run_dir):
    write_json_atomic(os.path.join(run_dir, "report.json"), report)


def _indent(lines, prefix):
    return [prefix + line for line in lines]


def _tail_block(title, text):
    out = ["  %s:" % title]
    if not text:
        out.append("    (empty)")
    else:
        out.extend(_indent(text.rstrip("\n").splitlines(), "    | "))
    return out


def _file_item(sign, item):
    if sign == "-":
        size = "%d bytes" % item.get("old_size", 0)
    elif sign == "~":
        size = "%d -> %d bytes" % (item.get("old_size", 0), item.get("size", 0))
    else:
        size = "%d bytes" % item.get("size", 0)
    kind = "" if item.get("type") == "file" else " [%s]" % item.get("type")
    lines = ["  %s %s  (%s)%s" % (sign, item["path"], size, kind)]
    if item.get("target"):
        lines.append("      link target: %s" % item["target"])
    if item.get("diff"):
        lines.extend(_indent(item["diff"], "      "))
        if item.get("diff_truncated"):
            lines.append("      ... diff cut at 200 lines")
    elif item.get("diff_note"):
        lines.append("      (%s; sha256 %s)" % (item["diff_note"], (item.get("sha256") or item.get("old_sha256") or "")[:16]))
    return lines


def _request_lines(r):
    lines = ["  %d. %s %s" % (r.get("seq", 0), r["method"], r["url"])]
    verdict = r["verdict"]
    if r.get("upstream_status") is not None:
        verdict += " (upstream status %s)" % r["upstream_status"]
    if r.get("error"):
        verdict += " (%s)" % r["error"]
    lines.append("     verdict: %s" % verdict)
    if r.get("note"):
        lines.append("     note: %s" % r["note"])
    for name, value in r.get("headers", []):
        lines.append("     %s: %s" % (name, value))
    if r.get("body") is not None:
        extra = ""
        if r.get("body_truncated"):
            extra = " (first %d of %d bytes)" % (r.get("body_stored", 0), r.get("body_length", 0))
        lines.append("     body%s:" % extra)
        body = r["body"]
        if len(body) > 4000:
            body = body[:4000] + "\n... %d more chars in report.json" % (len(r["body"]) - 4000)
        lines.extend(_indent(body.splitlines() or [""], "       "))
    elif r.get("body_base64"):
        lines.append("     body: %d bytes binary (base64 in report.json)" % r.get("body_length", 0))
    return lines


def render_text(report):
    L = []
    L.append("rehearse run %s" % report["run_id"])
    L.append("")
    L.append("Command")
    cmd = report["command"]
    L.append("  %s" % cmd["display"])
    L.append("  ran in: %s" % cmd["cwd_shadow"])
    ex = report["exit"]
    if ex.get("error"):
        L.append("  could not start: %s" % ex["error"])
    elif ex.get("timed_out"):
        L.append("  TIMED OUT after %s s; process tree killed (exit code %s)" % (report["options"]["timeout"], ex.get("code")))
    else:
        L.append("  exit code: %s   (%.1f s)" % (ex.get("code"), report.get("duration_s", 0)))
    L.extend(_tail_block("stdout (tail)", ex.get("stdout_tail", "")))
    L.extend(_tail_block("stderr (tail)", ex.get("stderr_tail", "")))
    L.append("")

    files = report["files"]
    n_add, n_mod, n_del = len(files["added"]), len(files["modified"]), len(files["deleted"])
    L.append("Files that would change (%d added, %d modified, %d deleted)" % (n_add, n_mod, n_del))
    if not (n_add or n_mod or n_del):
        L.append("  none")
    for item in files["added"]:
        L.extend(_file_item("+", item))
    for item in files["modified"]:
        L.extend(_file_item("~", item))
    for item in files["deleted"]:
        L.extend(_file_item("-", item))
    home = files.get("home_writes")
    if home is None:
        L.append("  Home writes: home was not redirected (--real-home), so they are not listed and were real.")
    else:
        L.append("  Written under the redirected home/temp (thrown away, never applied): %s"
                 % (len(home) or "none"))
        for h in home[:50]:
            L.append("    %s  (%d bytes)" % (h["path"], h["size"]))
        if len(home) > 50:
            L.append("    ... %d more in report.json" % (len(home) - 50))
    L.append("")

    net = report["network"]
    reqs = net["requests"]
    L.append("Network requests that would be sent (%d, mode %s)" % (len(reqs), net["mode"]))
    if not reqs:
        L.append("  none seen by the proxy")
    for r in reqs:
        L.extend(_request_lines(r))
    L.append("")

    L.append("Warnings")
    if not report["warnings"]:
        L.append("  none")
    for w in report["warnings"]:
        L.append("  - " + w)
    L.append("")

    c = report["containment"]
    L.append("Containment")
    L.append("  Contained in this run:")
    for s in c["contained"]:
        L.append("    - " + s)
    L.append("  NOT contained:")
    for s in c["not_contained"]:
        L.append("    - " + s)
    L.append("")
    L.append("Saved: %s" % report.get("saved_to", ""))
    if n_add or n_mod or n_del:
        L.append("Apply the file changes for real: rehearse apply %s   (network requests are never replayed)"
                 % report["run_id"])
    # program output, diffs, URLs and headers are untrusted: terminal escapes and other control characters
    # are shown as \u{...} so they cannot rewrite the report on screen
    return term.visible("\n".join(L) + "\n")
