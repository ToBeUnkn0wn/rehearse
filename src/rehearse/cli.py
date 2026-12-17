"""Command line: rehearse run / apply / runs / show / clean / mcp / tickets / ticket / approve / discard."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback

from . import __version__, preflight, procutil, redact, report, shadow, tickets, tls
from .netproxy import CaptureProxy
from .paths import (home_root, make_private_dir, new_run_id, now_iso, open_private, read_json, runs_dir,
                    shadows_dir, tmp_root, write_json_atomic)
from .term import one_line, visible

EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 1, 2
PROXY_VARS = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
NO_PROXY_VARS = ["NO_PROXY"]
CA_VARS = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO",
           "AWS_CA_BUNDLE", "PIP_CERT", "npm_config_cafile"]
TAIL_LINES, TAIL_CHARS = 40, 4000


def _out(text):
    sys.stdout.write(text)
    sys.stdout.flush()


def _err(text):
    sys.stderr.write(text.rstrip("\n") + "\n")
    sys.stderr.flush()


def _set_env(env, key, value):
    """Set a variable; on Windows first drop any differently-cased duplicate."""
    if os.name == "nt":
        for k in [k for k in env if k.upper() == key.upper()]:
            del env[k]
    env[key] = value


def _tail(data):
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    text = data or ""
    lines = text.splitlines()[-TAIL_LINES:]
    text = "\n".join(lines)
    return text[-TAIL_CHARS:]


def write_curlrc(directory, bundle_path):
    """A curl config for the rehearsal: trust the per-run CA.

    Schannel builds of curl (the curl.exe that ships with Windows) ignore CURL_CA_BUNDLE but honour an
    explicit cacert. ssl-no-revoke is needed because the throwaway CA publishes no revocation list.
    curl reads .curlrc (and _curlrc on Windows) from CURL_HOME first.
    """
    os.makedirs(directory, exist_ok=True)
    text = 'cacert = "%s"\nssl-no-revoke\n' % bundle_path.replace("\\", "/")
    for name in (".curlrc", "_curlrc"):
        with open(os.path.join(directory, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return directory


def _wait_quietly(proc, seconds=15):
    try:
        proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        pass


def _pump(stream, sink):
    try:
        for chunk in iter(lambda: stream.read(65536), b""):
            sink.append(chunk)
    except (OSError, ValueError):
        pass


def _inside(path, root):
    path = os.path.normcase(os.path.abspath(path))
    root = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


# ----------------------------------------------------------------------------- run

def build_env(proxy_url, home_dir, bundle_path, git_ceiling=None):
    env = dict(os.environ)
    for var in PROXY_VARS:
        _set_env(env, var, proxy_url)
        if os.name != "nt":
            env[var.lower()] = proxy_url
    for var in NO_PROXY_VARS:
        _set_env(env, var, "")
        if os.name != "nt":
            env[var.lower()] = ""
    _set_env(env, "npm_config_proxy", proxy_url)
    _set_env(env, "npm_config_https_proxy", proxy_url)
    _set_env(env, "npm_config_noproxy", "")
    _set_env(env, "NODE_USE_ENV_PROXY", "1")  # newer Node versions: make fetch() honour HTTP(S)_PROXY
    if bundle_path:
        for var in CA_VARS:
            _set_env(env, var, bundle_path)
    home_vars = []
    if home_dir:
        layout = {
            "HOME": "", "USERPROFILE": "",
            "APPDATA": os.path.join("AppData", "Roaming"), "LOCALAPPDATA": os.path.join("AppData", "Local"),
            "TEMP": "tmp", "TMP": "tmp",
            "XDG_CONFIG_HOME": ".config", "XDG_DATA_HOME": os.path.join(".local", "share"),
            "XDG_CACHE_HOME": ".cache",
        }
        if os.name != "nt":
            layout["TMPDIR"] = "tmp"
        for var, sub in layout.items():
            path = os.path.join(home_dir, sub) if sub else home_dir
            os.makedirs(path, exist_ok=True)
            _set_env(env, var, path)
            home_vars.append(var)
        if os.name == "nt":
            drive, rest = os.path.splitdrive(home_dir)
            if drive:
                _set_env(env, "HOMEDRIVE", drive)
                _set_env(env, "HOMEPATH", rest)
                home_vars += ["HOMEDRIVE", "HOMEPATH"]
    if git_ceiling:
        # git must not find a repository above the copy (a parent of the real folder, or a home folder that
        # is a repository and holds the temp folder), and must not be sent to the real one by GIT_DIR & co.
        for var in shadow.GIT_ENV_VARS:
            for k in [k for k in env if k.upper() == var]:
                del env[k]
        _set_env(env, "GIT_CEILING_DIRECTORIES", git_ceiling)
    return env, home_vars


def _win_which(prog, dirs, pathext):
    """Find prog the way cmd.exe does: each folder in order, the name as given if it has a PATHEXT
    extension, otherwise the name plus each PATHEXT extension."""
    exts = [e for e in pathext.split(";") if e]
    has_ext = os.path.splitext(prog)[1].lower() in [e.lower() for e in exts]
    names = [prog] if has_ext else [prog + e for e in exts]
    for d in dirs:
        if not d:
            continue
        for name in names:
            path = os.path.join(d.strip('"'), name)
            if os.path.isfile(path):
                return path
    return None


def _resolve_program(argv, work, env):
    prog = argv[0]
    if os.path.dirname(prog) and not os.path.isabs(prog):
        # a relative path like ./build.sh must run the copy, not the real file
        return [os.path.join(work, prog)] + argv[1:]
    if os.name == "nt" and not os.path.dirname(prog):
        # like cmd.exe: the current folder (the copy, never the real folder) first, then PATH, with PATHEXT
        path_var = next((v for k, v in env.items() if k.upper() == "PATH"), "")
        pathext = next((v for k, v in env.items() if k.upper() == "PATHEXT"), "") or ".COM;.EXE;.BAT;.CMD"
        found = _win_which(prog, [work] + path_var.split(os.pathsep), pathext)
    else:
        found = shutil.which(prog, path=env.get("PATH"))
    if found is None and not os.path.isabs(prog):
        return None
    return [found or prog] + argv[1:]


def cmd_run(opts, command):
    cwd = os.path.abspath(os.getcwd())
    if opts.shell is None and not command:
        _err("rehearse run: give a command after --, or --shell \"...\"")
        return EXIT_REFUSED
    if opts.shell is not None and command:
        _err("rehearse run: use either --shell or a command after --, not both")
        return EXIT_REFUSED

    # Only a redacted copy of the command is ever printed or saved; the command itself runs unchanged.
    shown_argv, secrets = redact.redact_argv(command)
    shown_shell = redact.redact_patterns(opts.shell, secrets) if opts.shell is not None else None

    findings = preflight.check(command, opts.shell, cwd)
    blocking = [f for f in findings if f["blocking"]]
    if opts.strict and blocking:
        _err("rehearse: refused to start (--strict):")
        for f in blocking:
            _err("  - " + visible(redact.redact_output(f["message"], secrets)))
        return EXIT_REFUSED
    warnings = [redact.redact_output(f["message"], secrets) for f in findings]

    run_id = new_run_id()
    shadow_root = os.path.join(shadows_dir(), run_id)
    work = os.path.join(shadow_root, "work")
    run_dir = os.path.join(runs_dir(), run_id)
    prune = [p for p in (tmp_root(), home_root()) if _inside(p, cwd)]
    max_bytes = None if opts.max_size <= 0 else int(opts.max_size * 1024 * 1024)
    started = time.time()
    make_private_dir(tmp_root())
    make_private_dir(shadows_dir())
    git_entries = []
    try:
        before, copy_notes = shadow.copy_tree(cwd, work, opts.exclude, prune, max_bytes, git_entries)
    except shadow.ShadowError as exc:
        shutil.rmtree(shadow_root, ignore_errors=True)
        _err("rehearse: refused: %s" % exc)
        return EXIT_REFUSED

    warnings.extend(copy_notes)
    git_yes, git_no, git_rewritten = shadow.isolate_git(cwd, work, os.path.join(shadow_root, "git"), git_entries)
    if not any(rel == ".git" for rel, _kind in git_entries):
        outer = shadow.enclosing_git_repo(cwd)
        if outer:
            git_yes.append("this folder is inside the git repository at %s, which was not copied. Git commands in "
                           "the rehearsal find no repository (GIT_CEILING_DIRECTORIES stops them at the copy), so "
                           "they fail instead of changing the real one." % outer)
    dropped = [v for v in shadow.GIT_ENV_VARS if any(k.upper() == v for k in os.environ)]
    if dropped:
        git_yes.append("removed %s from the environment, because they point git at a real repository"
                       % ", ".join(dropped))
    warnings.extend("Git: " + n for n in git_no)
    if opts.strict and git_no:
        shutil.rmtree(shadow_root, ignore_errors=True)
        _err("rehearse: refused to start (--strict):")
        for n in git_no:
            _err("  - " + visible(n))
        return EXIT_REFUSED
    home_dir = None if opts.real_home else os.path.join(shadow_root, "home")
    ca = None
    bundle = None
    if opts.no_tls:
        tls_reason = "interception turned off with --no-tls"
    elif not tls.available():
        tls_reason = "the optional 'cryptography' package is not installed: pip install rehearse[tls]"
    else:
        ca = tls.CertAuthority(os.path.join(shadow_root, "ca"), run_id)
        bundle = tls.write_bundle(os.path.join(shadow_root, "ca", "ca-bundle.pem"), ca.ca_pem)
        curl_home = write_curlrc(os.path.join(shadow_root, "curl"), bundle)
        tls_reason = ""

    proxy = CaptureProxy(opts.net, opts.fake_status, ca, debug=bool(os.environ.get("REHEARSE_DEBUG")),
                         tls_off_reason="turned off with --no-tls" if opts.no_tls else "install rehearse[tls]").start()
    env, home_vars = build_env(proxy.url, home_dir, bundle, git_ceiling=shadow_root)
    if ca is not None:
        _set_env(env, "CURL_HOME", curl_home)

    exit_info = {"code": None, "timed_out": False}
    stdout = stderr = b""
    leftovers_killed = False
    try:
        if opts.shell is not None:
            launch, use_shell = opts.shell, True
        else:
            launch, use_shell = _resolve_program(command, work, env), False
        if launch is None:
            exit_info["error"] = "program not found: %s" % command[0]
        else:
            try:
                proc = subprocess.Popen(launch, shell=use_shell, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        **procutil.new_group_kwargs())
            except OSError as exc:
                exit_info["error"] = "could not start: %s" % exc
            else:
                tracker = procutil.Tracker(proc)
                out_chunks, err_chunks = [], []
                pumps = [threading.Thread(target=_pump, args=(proc.stdout, out_chunks), daemon=True),
                         threading.Thread(target=_pump, args=(proc.stderr, err_chunks), daemon=True)]
                for t in pumps:
                    t.start()
                try:
                    try:
                        proc.wait(timeout=opts.timeout)
                    except subprocess.TimeoutExpired:
                        exit_info["timed_out"] = True
                        tracker.kill_tree()
                        _wait_quietly(proc)
                    except KeyboardInterrupt:
                        exit_info["interrupted"] = True
                        tracker.kill_tree()
                        _wait_quietly(proc)
                    exit_info["code"] = proc.returncode
                    # wait for the exit, not for pipe EOF: a background process the command left
                    # running would otherwise keep us waiting until the timeout
                    leftovers_killed = tracker.kill_leftovers()
                    for t, stream in zip(pumps, (proc.stdout, proc.stderr)):
                        t.join(10)
                        if not t.is_alive():
                            stream.close()
                finally:
                    tracker.close()
                stdout, stderr = b"".join(out_chunks), b"".join(err_chunks)
    finally:
        proxy.stop()
    if ca is not None:
        shutil.rmtree(os.path.join(shadow_root, "ca"), ignore_errors=True)
    finished = time.time()

    if not os.path.isdir(home_root()):
        make_private_dir(home_root())
    make_private_dir(runs_dir())
    make_private_dir(run_dir)
    # program output is redacted (pattern based) before it is saved or printed
    out_text = redact.redact_output((stdout or b"").decode("utf-8", errors="replace"), secrets)
    err_text = redact.redact_output((stderr or b"").decode("utf-8", errors="replace"), secrets)
    with open_private(os.path.join(run_dir, "stdout.txt"), "w", encoding="utf-8", newline="") as f:
        f.write(out_text)
    with open_private(os.path.join(run_dir, "stderr.txt"), "w", encoding="utf-8", newline="") as f:
        f.write(err_text)
    exit_info["stdout_tail"] = _tail(out_text)
    exit_info["stderr_tail"] = _tail(err_text)

    if exit_info.get("error"):
        warnings.append(redact.redact_output(exit_info["error"], secrets))
    requests = proxy.requests()
    for r in requests:
        if r.get("tls_rejected"):
            warnings.append(r["note"])
    after = shadow.snapshot_tree(work, opts.exclude)
    for rel, sha in git_rewritten.items():
        # files rehearse itself changed in the copy to keep git away from the real repository
        if rel in before and after.get(rel, {}).get("sha256") == sha:
            after[rel] = before[rel]
    changes = shadow.build_changes(cwd, work, before, after, os.path.join(run_dir, "files"))
    changes["home_writes"] = shadow.list_files(home_dir) if home_dir else None

    real_after = shadow.snapshot_tree(cwd, opts.exclude, prune)
    a, m, d = shadow.compare(before, real_after)
    real_changed = a + m + d

    ctx = {
        "cwd": cwd, "shadow_work": work, "real_dir_changed": real_changed, "real_files_checked": len(real_after),
        "excludes": list(opts.exclude), "home_redirected": home_dir is not None, "home_dir": home_dir,
        "home_vars": home_vars, "net_mode": opts.net, "tls_visible": ca is not None, "tls_reason": tls_reason,
        "ca_vars": CA_VARS + ["CURL_HOME"], "leftovers_killed": leftovers_killed, "copy_notes": copy_notes,
        "git_contained": git_yes, "git_not_contained": git_no,
    }
    rep = {
        "rehearse_version": __version__,
        "run_id": run_id,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(started)),
        "duration_s": round(finished - started, 2),
        "command": {"argv": shown_argv, "shell": shown_shell, "display": report.command_line(shown_argv, shown_shell),
                    "cwd_real": cwd, "cwd_shadow": work},
        "options": {"net": opts.net, "fake_status": opts.fake_status, "timeout": opts.timeout,
                    "real_home": opts.real_home, "exclude": opts.exclude, "max_size_mb": opts.max_size,
                    "strict": opts.strict, "no_tls": opts.no_tls, "keep_shadow": opts.keep_shadow},
        "exit": exit_info,
        "files": changes,
        "network": {"mode": opts.net, "tls_intercept": ca is not None, "requests": requests},
        "warnings": warnings,
        "containment": report.containment(ctx),
        "saved_to": os.path.join(run_dir, "report.json"),
    }
    # anything found as a secret on the command line is scrubbed wherever else it appears in the report
    for key in ("command", "exit", "network", "warnings"):
        rep[key] = redact.scrub_literals(rep[key], secrets)
    for kind in ("added", "modified", "deleted"):
        for item in changes[kind]:
            if item.get("diff"):
                item["diff"] = redact.scrub_literals(item["diff"], secrets)
    report.save(rep, run_dir)
    if not opts.keep_shadow:
        shutil.rmtree(shadow_root, ignore_errors=True)
        if os.path.exists(shadow_root):
            _err("rehearse: note: could not fully remove %s (a process may still hold files there)" % shadow_root)

    if opts.json:
        _out(json.dumps(rep, indent=2, ensure_ascii=True) + "\n")  # ASCII: no raw control characters
    else:
        _out(report.render_text(rep))
    return EXIT_OK


# ----------------------------------------------------------------------------- runs

def _load_run(run_id):
    if not shadow.safe_rel(run_id) or "/" in run_id or "\\" in run_id:
        raise FileNotFoundError(run_id)
    path = os.path.join(runs_dir(), run_id, "report.json")
    if not os.path.exists(path):
        raise FileNotFoundError(run_id)
    return read_json(path)


def cmd_apply(opts):
    try:
        rep = _load_run(opts.run_id)
    except FileNotFoundError:
        _err("rehearse: no run %s (see `rehearse runs`)" % one_line(opts.run_id))
        return EXIT_REFUSED
    changes = rep["files"]
    real_root = rep["command"]["cwd_real"]
    files_dir = os.path.join(runs_dir(), opts.run_id, "files")
    items = [i for k in ("added", "modified", "deleted") for i in changes.get(k, [])]
    bad = [i["path"] for i in items if not shadow.safe_rel(i["path"])]
    if bad:
        _err("rehearse: refused: the report contains unsafe paths: %s" % one_line(", ".join(map(repr, bad))))
        return EXIT_REFUSED
    if not items:
        _out("Nothing to apply: run %s changed no files.\n" % opts.run_id)
        return EXIT_OK
    if not os.path.isdir(real_root):
        _err("rehearse: refused: the original directory %s no longer exists" % one_line(real_root))
        return EXIT_REFUSED
    conflicts, blocked, renames = shadow.plan_apply(real_root, files_dir, changes)
    if blocked:
        _err("rehearse: refused to apply run %s: %d change(s) cannot be applied safely in %s"
             % (opts.run_id, len(blocked), one_line(real_root)))
        for c in blocked:
            _err("  ! %s: %s" % (one_line(c["path"]), one_line(c["reason"])))
        _err("Nothing was written. --force does not override this.")
        return EXIT_REFUSED
    if conflicts and not opts.force:
        _err("rehearse: refused to apply run %s: %d conflict(s) in %s" % (opts.run_id, len(conflicts),
                                                                          one_line(real_root)))
        for c in conflicts:
            _err("  ! %s: %s" % (one_line(c["path"]), one_line(c["reason"])))
        _err("Nothing was written. Re-run the rehearsal, or use --force to overwrite anyway.")
        return EXIT_REFUSED
    done, error = [], None
    try:
        shadow.apply_changes(real_root, files_dir, changes, done, renames)
    except (OSError, shadow.ShadowError, shutil.Error) as exc:
        error = "%s: %s" % (type(exc).__name__, exc)
    entry = {"at": now_iso(), "forced": bool(conflicts), "count": len(done),
             "changes": [{"kind": k, "path": p} for k, p in done]}
    if error:
        entry["error"] = error
    rep.setdefault("applied", []).append(entry)
    write_json_atomic(os.path.join(runs_dir(), opts.run_id, "report.json"), rep)
    _out("Applied run %s to %s:\n" % (opts.run_id, one_line(real_root)))
    for kind, path in done:
        _out("  %s %s\n" % ({"added": "+", "modified": "~", "deleted": "-", "renamed": "R"}[kind], one_line(path)))
    if error:
        _err("rehearse: apply stopped part-way: %s" % one_line(error))
        _err("Only the changes listed above were written (also recorded under \"applied\" in report.json).")
        return EXIT_ERROR
    if conflicts:
        _out("(--force: %d conflict(s) overwritten)\n" % len(conflicts))
    _out("Network requests are never replayed.\n")
    return EXIT_OK


def cmd_runs(opts):
    base = runs_dir()
    if not os.path.isdir(base):
        _out("No runs yet.\n")
        return EXIT_OK
    rows = []
    for rid in sorted(os.listdir(base)):
        try:
            rep = read_json(os.path.join(base, rid, "report.json"))
        except (OSError, ValueError):
            continue
        f = rep.get("files", {})
        rows.append("%s  exit %-4s  files +%d ~%d -%d  requests %-3d  %s" % (
            rid, rep.get("exit", {}).get("code"), len(f.get("added", [])), len(f.get("modified", [])),
            len(f.get("deleted", [])), len(rep.get("network", {}).get("requests", [])),
            one_line(rep.get("command", {}).get("display", "")[:60])))
    _out(("\n".join(rows) + "\n") if rows else "No runs yet.\n")
    return EXIT_OK


def cmd_show(opts):
    try:
        rep = _load_run(opts.run_id)
    except FileNotFoundError:
        _err("rehearse: no run %s" % opts.run_id)
        return EXIT_REFUSED
    if opts.json:
        _out(json.dumps(rep, indent=2, ensure_ascii=True) + "\n")
    else:
        _out(report.render_text(rep))
    return EXIT_OK


def cmd_clean(opts):
    cutoff = None if opts.older_than is None else time.time() - opts.older_than * 86400
    removed = 0
    for base in (runs_dir(), shadows_dir()):
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            path = os.path.join(base, name)
            if not os.path.isdir(path):
                continue
            if cutoff is not None and os.path.getmtime(path) > cutoff:
                continue
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    _out("Removed %d run/shadow folder(s).\n" % removed)
    return EXIT_OK


# ----------------------------------------------------------------------------- tickets (human side)

def cmd_tickets(opts):
    items = tickets.list_all()
    if not opts.all:
        items = [t for t in items if t.get("status") in ("pending", "approved")]
    if not items:
        _out("No %stickets.\n" % ("" if opts.all else "open "))
        return EXIT_OK
    _out("id        status      created                    server/tool\n")
    for t in items:
        _out(tickets.summary_line(t) + "\n")
    return EXIT_OK


def _load_ticket(tid):
    try:
        return tickets.load(tid)
    except tickets.TicketError as exc:
        _err("rehearse: %s" % exc)
        return None


def cmd_ticket(opts):
    t = _load_ticket(opts.id)
    if t is None:
        return EXIT_REFUSED
    _out(tickets.preview(t, full=True) + "\n\n")
    _out("Status: %s\nCreated: %s\n" % (t.get("status"), t.get("created")))
    for key in ("approved_at", "committed_at", "discarded_at", "error"):
        if t.get(key):
            _out("%s: %s\n" % (key, one_line(t[key])))
    if t.get("result") is not None:
        _out("Result: %s\n" % visible(json.dumps(t["result"], ensure_ascii=False, indent=2)))
    if not tickets.hash_ok(t):
        _out("WARNING: this ticket does not match its hash (it was changed after creation/approval).\n")
    return EXIT_OK


def cmd_approve(opts):
    t = _load_ticket(opts.id)
    if t is None:
        return EXIT_REFUSED
    if t.get("status") != "pending":
        _err("rehearse: ticket %s is %s; only pending tickets can be approved." % (opts.id, t.get("status")))
        return EXIT_REFUSED
    if not tickets.hash_ok(t):
        _err("rehearse: refused: ticket %s was changed after it was created (hash mismatch)." % opts.id)
        return EXIT_REFUSED
    _out(tickets.preview(t, full=True) + "\n\n")
    _out("\n".join(tickets.summary_lines(t)) + "\n\n")
    if not opts.yes:
        try:
            sys.stdin.reconfigure(encoding="utf-8-sig")  # some shells pipe a BOM before the answer
        except (AttributeError, ValueError):
            pass
        try:
            answer = input("Approve this exact call (%d argument(s))? It will run once when the agent commits "
                           "it. [y/N] " % (len(t["arguments"]) if isinstance(t.get("arguments"), dict) else 1))
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            _out("Not approved. The ticket stays pending.\n")
            return EXIT_REFUSED
    t["status"] = "approved"
    t["approved_at"] = now_iso()
    t["approved_hash"] = tickets.call_hash(t["server"], t["tool"], t["arguments"])
    tickets.save(t)
    _out("Approved ticket %s. The agent can now call rehearse_commit with {\"ticket\": \"%s\"}.\n" % (opts.id, opts.id))
    return EXIT_OK


def cmd_discard(opts):
    if _load_ticket(opts.id) is None:
        return EXIT_REFUSED
    try:
        t = tickets.discard(opts.id)
    except tickets.TicketError as exc:
        _err("rehearse: %s." % exc)
        return EXIT_REFUSED
    _out("Discarded ticket %s.\n" % opts.id)
    if t.get("error"):
        _out("Note: %s.\n" % one_line(t["error"]))
    return EXIT_OK


def cmd_mcp(opts):
    from .gate import run_gate
    return run_gate(opts.config)


# ----------------------------------------------------------------------------- parser

def build_parser():
    p = argparse.ArgumentParser(prog="rehearse",
                                description="Preview what a command or an MCP tool call would do, without it happening.")
    p.add_argument("--version", action="version", version="rehearse " + __version__)
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    r = sub.add_parser("run", help="rehearse a command in a copy of this directory",
                       usage="rehearse run [options] -- COMMAND [ARGS...]")
    r.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="do not copy matching paths (repeatable; matches the relative path or the name)")
    r.add_argument("--max-size", type=float, default=2000, metavar="MB",
                   help="refuse to copy more than this (default 2000; 0 = no limit)")
    r.add_argument("--net", choices=["capture", "reads", "block"], default="capture",
                   help="capture (default): send nothing; reads: really send GET/HEAD/OPTIONS; block: refuse all")
    r.add_argument("--fake-status", type=int, default=200, metavar="CODE",
                   help="status code of the fake response in capture mode (default 200)")
    r.add_argument("--real-home", action="store_true", help="do NOT redirect home/AppData/temp (writes there are real)")
    r.add_argument("--shell", metavar="STRING", help="run STRING through the platform shell")
    r.add_argument("--timeout", type=float, default=300, metavar="SEC", help="kill the process tree after SEC (default 300)")
    r.add_argument("--strict", action="store_true", help="refuse to start when preflight finds an escape route")
    r.add_argument("--no-tls", action="store_true", help="do not intercept HTTPS (tunnels are refused)")
    r.add_argument("--keep-shadow", action="store_true", help="keep the shadow copy after the run")
    r.add_argument("--json", action="store_true", help="print the report as JSON")
    r.add_argument("command", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)

    a = sub.add_parser("apply", help="copy a run's file changes into the real directory")
    a.add_argument("run_id")
    a.add_argument("--force", action="store_true", help="apply even if real files changed since the snapshot")

    sub.add_parser("runs", help="list past runs")
    s = sub.add_parser("show", help="print a saved report")
    s.add_argument("run_id")
    s.add_argument("--json", action="store_true")
    c = sub.add_parser("clean", help="remove saved runs and shadow copies")
    c.add_argument("--older-than", type=float, metavar="DAYS")

    m = sub.add_parser("mcp", help="run the MCP gate (stdio server)")
    m.add_argument("--config", required=True, help="gate.json")

    t = sub.add_parser("tickets", help="list open tickets")
    t.add_argument("--all", action="store_true", help="include committed/failed/discarded")
    t1 = sub.add_parser("ticket", help="show one ticket in full")
    t1.add_argument("id")
    ap = sub.add_parser("approve", help="approve a ticket (a human decision)")
    ap.add_argument("id")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    d = sub.add_parser("discard", help="discard a ticket")
    d.add_argument("id")
    return p


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    command = []
    if argv and argv[0] == "run" and "--" in argv:
        i = argv.index("--")
        argv, command = argv[:i], argv[i + 1:]
    parser = build_parser()
    opts = parser.parse_args(argv)
    if opts.cmd is None:
        parser.print_help()
        return EXIT_REFUSED
    try:
        if opts.cmd == "run":
            if not command:
                command = list(opts.command or [])
            return cmd_run(opts, command)
        handler = {
            "apply": cmd_apply, "runs": cmd_runs, "show": cmd_show, "clean": cmd_clean, "mcp": cmd_mcp,
            "tickets": cmd_tickets, "ticket": cmd_ticket, "approve": cmd_approve, "discard": cmd_discard,
        }[opts.cmd]
        return handler(opts)
    except KeyboardInterrupt:
        _err("rehearse: interrupted")
        return EXIT_ERROR
    except Exception:
        _err("rehearse: internal error:\n" + traceback.format_exc())
        return EXIT_ERROR
