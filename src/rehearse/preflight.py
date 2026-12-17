"""Checks made before a run starts. They warn; with --strict, blocking ones refuse the run."""

import os
import re
import shlex

RAW_SOCKET_PROGRAMS = {
    "ssh", "scp", "sftp", "rsync", "psql", "mysql", "redis-cli", "mongosh", "nc", "telnet", "ftp",
}
WRAPPERS = {"env", "sudo", "nohup", "time", "nice", "exec", "xargs", "timeout", "cmd", "sh", "bash",
            "zsh", "powershell", "pwsh", "npx", "uvx", "/c", "-c", "/k"}
SEPARATORS = {"|", "||", "&&", ";", "&"}
GIT_NETWORK = {"push", "fetch", "pull", "clone", "ls-remote", "submodule", "remote"}
_WIN_ABS = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/][\\/])")
_WIN_DRIVE_RELATIVE = re.compile(r"^[A-Za-z]:(?![\\/])")    # C:foo resolves against C:'s current folder
_WIN_ROOT_RELATIVE = re.compile(r"^(?:\\(?!\\)|/(?!/)[^/\\]*[/\\])")  # \Users\x, /Users/x (not /c, /E)
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PS_WEB = re.compile(r"(?i)\b(invoke-webrequest|invoke-restmethod|iwr|irm|webclient|httpclient|"
                     r"start-bitstransfer|wget|curl(?!\.exe))\b")


def program_name(token):
    base = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _looks_absolute(text, nt=None):
    if os.name == "nt" if nt is None else nt:
        return bool(_WIN_ABS.match(text))
    return text.startswith("/")


def _windows_relative_kind(text, nt=None):
    """On Windows: "drive-relative" for C:foo, "root-relative" for \\Users\\x or /Users/x, else None.

    Neither resolves inside the copy: a root-relative path lands on the current drive's root and a
    drive-relative one in that drive's current folder, both of which can be the real folder.
    A lone "/x" is not reported: on Windows it is almost always a switch (cmd /c, robocopy /E).
    """
    if not (os.name == "nt" if nt is None else nt):
        return None
    if _WIN_ABS.match(text):
        return None
    if _WIN_DRIVE_RELATIVE.match(text):
        return "drive-relative"
    if _WIN_ROOT_RELATIVE.match(text):
        return "root-relative"
    return None


def _inside(path, root):
    path = os.path.normcase(os.path.abspath(path))
    root = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives
        return False


def tokens_for(argv, shell_string):
    if shell_string is None:
        return list(argv)
    try:
        return shlex.split(shell_string, posix=(os.name != "nt"))
    except ValueError:
        return shell_string.split()


def _program_positions(tokens):
    """Indexes of tokens that are probably programs being started."""
    positions = []
    expect = True
    for i, tok in enumerate(tokens):
        if tok in SEPARATORS:
            expect = True
            continue
        if expect:
            if _ASSIGNMENT.match(tok) or tok.isdigit() or (tok.startswith("-") and tok.lower() != "-c"):
                continue  # FOO=1, "timeout 5", "sudo -u x": the program comes later
            positions.append(i)
            expect = program_name(tok) in WRAPPERS or tok.lower() in WRAPPERS
            continue
    return positions


def check(argv, shell_string, cwd, nt=None):
    """Return a list of findings: {"kind", "message", "blocking"}. nt overrides the OS check (for tests)."""
    findings = []
    tokens = tokens_for(argv, shell_string)
    if not tokens:
        return findings
    progs = [(i, program_name(tokens[i])) for i in _program_positions(tokens)]
    for i, name in progs:
        if name in RAW_SOCKET_PROGRAMS:
            findings.append({
                "kind": "raw-network-program",
                "message": "'%s' talks to the network directly and ignores HTTP proxy settings: "
                           "its traffic would NOT be captured" % tokens[i],
                "blocking": True,
            })
        if name == "powershell":
            web = any(_PS_WEB.search(t) for t in tokens[i + 1:])
            findings.append({
                "kind": "powershell-proxy",
                "message": "Windows PowerShell 5.1 web cmdlets (Invoke-WebRequest, Invoke-RestMethod, WebClient) "
                           "ignore HTTP_PROXY and use the system proxy: their traffic would NOT be captured"
                           + ("" if web else " (no web cmdlet seen in the arguments)"),
                "blocking": web,
            })
        if name == "git" and any(t in GIT_NETWORK for t in tokens[i + 1:]):
            findings.append({
                "kind": "git-network",
                "message": "git network commands over ssh (git@host:..., ssh://) bypass the proxy; "
                           "only http(s) remotes are captured",
                "blocking": False,
            })
    program_indexes = {i for i, _ in progs}
    for i, tok in enumerate(tokens):
        if i in program_indexes:
            continue  # programs themselves may live anywhere
        candidates = [tok]
        if "=" in tok:
            candidates.append(tok.split("=", 1)[1])
        for c in candidates:
            c = c.strip("'\"")
            relative_kind = _windows_relative_kind(c, nt)
            if relative_kind:
                findings.append({
                    "kind": "absolute-path-outside",
                    "message": "argument %r is a %s Windows path: it does not resolve inside the copy, so "
                               "writes through it would be real (use a path relative to the folder)"
                               % (tok, relative_kind),
                    "blocking": True,
                })
                break
            if not _looks_absolute(c, nt):
                continue
            if _inside(c, cwd):
                findings.append({
                    "kind": "absolute-path-inside",
                    "message": "argument %r is an absolute path into the REAL working directory, not the copy: "
                               "writes through it would be real (use a relative path)" % tok,
                    "blocking": True,
                })
            else:
                findings.append({
                    "kind": "absolute-path-outside",
                    "message": "argument %r is outside the working directory: writes there would be real" % tok,
                    "blocking": True,
                })
            break
    return findings
