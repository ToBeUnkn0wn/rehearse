# rehearse

A dry run for the real world. `rehearse run` runs a command in a copy of your folder, with its HTTP(S)
traffic caught by a local proxy, and tells you which files it would change and which requests it would send.
`rehearse mcp` sits in front of MCP tool servers and turns every write-like tool call into a preview plus a
ticket that only a human can approve.

It is a preview, not a sandbox. Every report has a Containment section that says exactly what was and was not
contained in that run.

## Install

```
pip install -e .            # core: standard library only, Python 3.10+
pip install -e ".[tls]"     # optional: adds `cryptography`, needed to see inside HTTPS requests
```

Both give you the `rehearse` command; `python -m rehearse` works too.

Platforms: developed and tested on Windows 11. The Linux and macOS code paths are written but have not been
run yet; reports of what breaks there are welcome.

## 60 seconds with `rehearse run`

A small release script that bumps a version file, writes a changelog and posts to a release API:

```
rehearse run -- python release.py
```

Real output (Windows, with the `tls` extra installed):

```
rehearse run 20261216-205940-fef5ef

Command
  python release.py
  ran in: C:\Users\you\AppData\Local\Temp\rehearse\shadows\20261216-205940-fef5ef\work
  exit code: 0   (0.4 s)
  stdout (tail):
    | {"rehearse": "captured"}
  stderr (tail):
    (empty)

Files that would change (1 added, 1 modified, 0 deleted)
  + CHANGELOG.md  (21 bytes)
      --- /dev/null
      +++ b/CHANGELOG.md
      @@ -0,0 +1,2 @@
      +## 1.4.2
      +- release
  ~ VERSION.txt  (17 -> 17 bytes)
      --- a/VERSION.txt
      +++ b/VERSION.txt
      @@ -1 +1 @@
      -version = 1.4.1
      +version = 1.4.2
  Written under the redirected home/temp (thrown away, never applied): none

Network requests that would be sent (1, mode capture)
  1. POST https://api.example.com/v1/releases
     verdict: captured
     Accept-Encoding: identity
     Content-Length: 68
     Host: api.example.com
     User-Agent: Python-urllib/3.12
     Content-Type: application/json
     Authorization: [redacted 21 chars]
     Connection: close
     body:
       {"version": "1.4.2", "notify": "team@example.com", "token": "[redacted 5 chars]"}

Warnings
  none

Containment
  Contained in this run:
    - Working directory copied: yes. The command ran in C:\Users\you\AppData\Local\Temp\rehearse\shadows\20261216-205940-fef5ef\work, not in C:\projects\release-demo.
    - Real working directory re-hashed after the run: unchanged (2 files checked).
    - Home redirected: yes, via environment variables (HOME, USERPROFILE, APPDATA, LOCALAPPDATA, TEMP, TMP, XDG_CONFIG_HOME, XDG_DATA_HOME, XDG_CACHE_HOME, HOMEDRIVE, HOMEPATH) to C:\Users\you\AppData\Local\Temp\rehearse\shadows\20261216-205940-fef5ef\home. Programs that ask the OS for the home folder directly still see the real one.
    - HTTP(S) via proxy: mode capture: nothing was forwarded; every request got a fake response. Only programs that honour HTTP_PROXY/HTTPS_PROXY go through it.
    - TLS contents visible: yes, for programs that trust the throwaway per-run CA (offered through SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, NODE_EXTRA_CA_CERTS, GIT_SSL_CAINFO, AWS_CA_BUNDLE, PIP_CERT, npm_config_cafile, CURL_HOME; its private key never touched disk). CURL_HOME points at a rehearsal .curlrc (cacert, ssl-no-revoke), so your own .curlrc is not read during the rehearsal. Programs that ignore these or pin certificates fail their HTTPS calls instead, and that shows up as a refused CONNECT and a warning.
    - Processes the command left running were killed when it exited (Windows job object). Processes started through other services (schedulers, daemons, the OS shell) are not tracked.
  NOT contained:
    - Secret redaction of the command line and its output is pattern based (headers, secret-named flags and key=value pairs, Bearer/Basic tokens, URL userinfo, plus the exact values found that way). A secret printed with no recognisable context can be missed. Stored copies of changed files (kept for apply) are not redacted.
    - Writes to absolute paths outside the copy are NOT contained.
    - Programs that ignore proxy settings are NOT contained (they reach the network directly).
    - Non-HTTP network traffic is NOT contained (raw TCP/UDP, DNS lookups, ssh, database protocols).
    - Anything a child process does outside these is NOT contained (other environment variables, the registry, system services, IPC, other machines).

Saved: C:\Users\you\.rehearse\runs\20261216-205940-fef5ef\report.json
Apply the file changes for real: rehearse apply 20261216-205940-fef5ef   (network requests are never replayed)
```

Your real folder is untouched. If you like the file changes:

```
rehearse apply 20261216-205940-fef5ef
```

`apply` copies the recorded changes into the real folder only if every file it touches still has the hash it
had when the rehearsal started. Otherwise it lists the conflicts and writes nothing (`--force` overrides).
It checks every change before it writes anything. It never writes through a symlink or junction in the real
folder, or to a path that resolves outside it, and checks again just before each write; `--force` does not
override that. Deletions go first and writes after, so a file that became a folder (or the reverse) applies.
On Windows and macOS a case-only rename (`Notes.txt` to `notes.txt`) is applied as a rename. If a write fails
part-way, the changes that were written are printed and recorded under `applied` in `report.json`.
Network requests are never replayed.

### What `run` does

1. Copies the current folder to `<REHEARSE_TMP or system temp>/rehearse/shadows/<run-id>/work`, hashing every
   file on the way. Symlinks are copied as links and never followed (a link that points outside the folder is
   reported, because writes through it are real). Windows junctions are not copied.
   Git: a `.git` folder is copied with the rest, so git commands change only the copy (a `core.worktree`
   setting is removed from the copy). A `.git` file (linked worktree, submodule, `--separate-git-dir`) names a
   git dir by path; when that git dir is outside the folder, the copy gets its own git dir (refs, HEAD, index,
   config, hooks; objects are only read from the real repository) and its `.git` file points there. Git state
   changes made that way are thrown away and never applied. `GIT_CEILING_DIRECTORIES` stops git from finding
   a repository above the copy, and `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`,
   `GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES` are removed. If the copy cannot get its own
   git dir, the report says so under NOT contained and `--strict` refuses the run.
2. Starts a capture proxy on 127.0.0.1 and runs the command in the copy, with `HTTP_PROXY`, `HTTPS_PROXY`,
   `ALL_PROXY` (and lowercase), `npm_config_proxy`/`npm_config_https_proxy` pointing at it, `NO_PROXY`
   emptied and `NODE_USE_ENV_PROXY=1`. The command gets no stdin. On Windows a bare program name is looked
   up the way `cmd.exe` does it: the copy first, then `PATH`, with the `PATHEXT` extensions, so
   `rehearse run -- build` runs the copy's `build.bat`.
3. Redirects `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP`, `XDG_*` (and `TMPDIR`,
   `HOMEDRIVE`/`HOMEPATH`) into a throwaway home, unless you pass `--real-home`.
4. With the `tls` extra: makes a CA for this run only, mints a certificate per host, and points
   `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`,
   `AWS_CA_BUNDLE` (also `PIP_CERT`, `npm_config_cafile`) at a bundle of that CA plus your system roots.
   It also points `CURL_HOME` at a per-run folder whose `.curlrc` and `_curlrc` say `cacert = "<bundle>"` and
   `ssl-no-revoke`. That is what makes the curl.exe that ships with Windows (Schannel) work: it ignores
   `CURL_CA_BUNDLE`, and without `ssl-no-revoke` it fails because the throwaway CA has no revocation list
   (checked with curl 8.23.0 Schannel). Your own `.curlrc` is not read during a rehearsal.
   Without the `tls` extra, HTTPS tunnels are refused and only "TLS connection to host:port" is recorded.
   Nothing is ever installed into the OS trust store. A program that does not trust the rehearsal CA
   (PowerShell 7 `Invoke-WebRequest`, .NET `HttpClient`, other Schannel or OS-store clients, certificate pinning) fails its
   handshake; the report then lists a refused CONNECT and a warning saying which host it was and that the
   request contents are unknown. Nothing is sent upstream in that case.
5. After the command exits: stops anything it left running, diffs the copy against the snapshot, re-hashes the
   real folder to prove it did not change, writes the report, and deletes the copy (`--keep-shadow` keeps it).

Reports are saved to `<REHEARSE_HOME or ~/.rehearse>/runs/<run-id>/report.json`, with the changed files next
to them so `apply` works later. Full stdout and stderr are saved as `stdout.txt` and `stderr.txt`. On Linux
and macOS the runs, tickets and shadow folders are created readable by you only (folders 0700, files 0600).
The printed report shows terminal escapes and other control characters in program output, diffs, URLs and
headers as `\u{...}`, so a rehearsed command cannot redraw the report on screen.

### Options

| option | meaning |
|---|---|
| `--net capture` | default. Nothing leaves the machine. Every request is recorded and answered with `--fake-status` (default 200), body `{"rehearse":"captured"}`, header `X-Rehearse: captured`. |
| `--net reads` | GET, HEAD and OPTIONS are really sent (with normal certificate checks) and recorded; everything else is captured. A request is recorded before it is sent, so one that got no answer before the run ended is listed as `forwarded-no-answer`. Requests addressed to the proxy itself are refused. |
| `--net block` | every request is recorded and refused with 403. |
| `--exclude GLOB` | do not copy matching paths (repeatable). Excluded paths are not checked either; the report says so. |
| `--max-size MB` | refuse to copy a folder larger than this (default 2000, 0 = no limit). |
| `--real-home` | do not redirect home and temp folders. The report then says those writes were real. |
| `--shell "..."` | run a string through the platform shell instead of an argument list. |
| `--timeout SEC` | kill the whole process tree after SEC seconds (default 300). |
| `--strict` | refuse to start (exit 2) when preflight finds an escape route (see below). |
| `--no-tls` | do not intercept HTTPS even if `cryptography` is installed. |
| `--keep-shadow` | keep the copy after the run. |
| `--json` | print the report as JSON. |

Preflight warns about arguments that are absolute paths (outside the folder, or into the real folder instead
of the copy) and about programs that ignore HTTP proxies (`ssh, scp, sftp, rsync, psql, mysql, redis-cli,
mongosh, nc, telnet, ftp`). On Windows, root-relative paths (`\Users\you\out.txt`, `/Users/you/out.txt`) and
drive-relative paths (`C:out.txt`) count as outside the copy too; a lone `/x` is taken as a switch. With
`--strict` these refuse the run.

Exit codes of `rehearse run`: 0 when the rehearsal itself worked (the command's own exit code is in the
report), 2 when it was refused (preflight, too big, no command), 1 for internal errors.

Secrets in requests: headers, query parameters and JSON, form or multipart fields with a secret name, URL
userinfo, Bearer/Basic tokens and bot tokens in a URL path (`/bot123456:ABC.../`) are replaced with
`[redacted N chars]` before anything is stored or printed. One name rule is used everywhere (requests, command
lines, program output). Names are split into words first, so `accessToken`, `access-token` and `ACCESS_TOKEN`
are the same. A name is secret when any word is `password`, `passwd`, `passphrase`, `secret`, `apikey` or
`credential(s)`, or its last word is one of `token`, `key`, `secret`, `password`, `pwd`, `pass`, `auth`,
`authorization`, `authentication`, `cookie`, `signature`, `sig`, `session`, `otp`, `bearer` (for example
`X-Auth`, `clientSecret`, `privateKey`, `aws_secret_access_key`, `X-Amz-Signature`, `key`). `token` and `key`
count only as the last word, so `max_tokens` and `token_count` stay visible. Binary bodies are stored as
base64 and are not redacted.

Secrets in the command line and its output: the command runs with its real arguments, but only a redacted
copy is printed or saved (report text, `report.json`, `rehearse runs`). That covers header-style arguments
(`Authorization: ...`, `X-Api-Key: ...`), `-u user:pass` / `--user`, secret-named flags (`--token X`,
`--password X`, `--api-key=X`, `--accessToken X`), sensitive `key=value` pairs (also inside a `-d` body, a URL
query or a `sh -c` string such as `AWS_SECRET_ACCESS_KEY=...`), quoted pairs and keyword arguments in code
strings, `mysql -pPASSWORD`, URL userinfo, bot tokens in URLs and bare `Bearer`/`Basic` tokens. The command's stdout and stderr
get the same pattern pass before they are saved or printed, and every secret value found in the command line
is also removed wherever else it appears. This is pattern based: a secret printed with no recognisable
context (and not on the command line) can be missed, and the report says so. Copies of changed files kept for
`apply` are not redacted.

Other commands: `rehearse runs` lists past runs, `rehearse show <run-id>` reprints a report,
`rehearse clean [--older-than DAYS]` deletes saved runs and leftover copies.

## The MCP gate

`rehearse mcp --config gate.json` is a stdio MCP server that is itself a client of other stdio MCP servers.
It exposes their tools as `<server>__<tool>`. Read tools pass straight through. Every other tool call is not
executed: it becomes a ticket, and the agent gets back a preview, the line "NOT executed." and the ticket id.

Sample `gate.json` (also in `examples/gate.json`):

```json
{
  "servers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    },
    "github": {
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "put-your-token-here" },
      "timeout": 120
    }
  },
  "policy": {
    "read": ["files__read_*", "files__list_*", "github__get_*", "github__list_*"],
    "write": ["*__delete_*", "github__merge_*"],
    "approval": "human"
  }
}
```

Register it in any MCP client that launches stdio servers:

```json
{
  "mcpServers": {
    "rehearse": {
      "command": "rehearse",
      "args": ["mcp", "--config", "/absolute/path/to/gate.json"],
      "env": { "REHEARSE_HOME": "/a/folder/the/agent/cannot/write" }
    }
  }
}
```

How a tool is classified, first match wins: a policy `write` glob, a policy `read` glob, the downstream's own
`annotations.readOnlyHint == true`, otherwise write. Unknown is always write. Globs match the exposed name
`<server>__<tool>`, case-sensitive. Optional per-server `timeout` (seconds per call, default 120) and a
top-level `startup_timeout` (default 60). A server that fails to start is skipped; `rehearse_status` says why.

Gated tools keep their input schema; their description gets one extra line: "Gated by rehearse: calling this
does not execute it; it returns a preview and a ticket." Their `outputSchema` is dropped, because the gate
returns a preview instead of the tool's structured output.

### Approval flow

What the agent sees when it calls a gated tool (real output from the test server in `tests/`):

```
rehearse preview of a gated tool call (unknown, so treated as a write).

Server: mail
Tool:   send_message   (exposed as mail__send_message)
Arguments:
  to: "pat@example.com"
  text: (text, 49 chars)
    | The deploy is done.
    | Rollback plan is in the wiki.

NOT executed.
Ticket: 16f582dd
A human must approve it in a terminal:
  rehearse approve 16f582dd
Then call rehearse_commit with {"ticket": "16f582dd"} to run it once, exactly as shown.
```

If the agent calls `rehearse_commit` now, it is refused:

```
rehearse: ticket 16f582dd is pending, not approved. A human must run `rehearse approve 16f582dd` in a terminal first. There is no MCP tool that approves.
```

A person looks at it and approves it in a terminal:

```
$ rehearse tickets
id        status      created                    server/tool
16f582dd  pending     2026-12-17T01:51:08+00:00  mail/send_message

$ rehearse approve 16f582dd
Server: mail
Tool:   send_message   (exposed as mail__send_message)
Arguments:
  to: "pat@example.com"
  text: (text, 49 chars)
    | The deploy is done.
    | Rollback plan is in the wiki.

Summary of mail/send_message, 2 argument(s), one line each (long values are cut here, not above):
  = "to": "pat@example.com"
  = "text": "The deploy is done.\nRollback plan is in the wiki."

Approve this exact call (2 argument(s))? It will run once when the agent commits it. [y/N] y
Approved ticket 16f582dd. The agent can now call rehearse_commit with {"ticket": "16f582dd"}.
```

Then `rehearse_commit` forwards exactly the stored arguments once and saves the result on the ticket. A ticket
runs at most once (`committed`, or `failed` with the error). Each ticket stores a sha256 of its server, tool
and arguments; if the file is edited after creation or approval, commit refuses. The human-side preview shows
every string in full, with control characters (terminal escapes, bidi overrides, zero-width characters) shown
as `\u{...}`. Argument names are always shown on one line with newlines escaped. Right above the prompt, a
summary repeats every argument on one line each (newlines shown as `\n`, long values cut and marked), and the
prompt states the number of arguments, so an argument cannot hide text from the person approving it or push
the real fields off the screen with a fake preview.

If the gate stops during a commit (crash, killed process), the ticket stays `committing` and is never sent
again. Its lock file records the gate's process id; once that process is gone (or the lock is a day old),
`rehearse discard <id>` closes the ticket and notes that the call may or may not have run. Discard and commit
take the same lock, so they cannot overlap.

Agent tools: `rehearse_pending`, `rehearse_show {ticket}`, `rehearse_commit {ticket}`,
`rehearse_discard {ticket}`, `rehearse_status`. Human commands: `rehearse tickets [--all]`,
`rehearse ticket <id>`, `rehearse approve <id> [--yes]`, `rehearse discard <id>`.

`"approval": "agent"` lets `rehearse_commit` run pending tickets with no human approval. That is unsafe: the
gate then only adds a preview step. Use it only when you want the preview and the audit trail, not the stop.

The gate is a seatbelt, not a jail. Tickets are JSON files in `<REHEARSE_HOME>/tickets/`. An agent that also
has shell or file access to that folder can approve its own ticket (or rewrite one and its hash). If that
matters, set `REHEARSE_HOME` to a folder the agent cannot write. Tickets hold the full arguments, including
any secrets the agent passed, so keep the folder private. On Linux and macOS rehearse creates the tickets
folder as 0700 and ticket files as 0600; on Windows they keep the default permissions of the folder.

## What it does not do

- It is a preview, not a sandbox. For real isolation use a container or a VM.
- Writes to absolute paths outside the copied folder are real. The report re-hashes the real folder after the
  run and says if it changed, but anything else on disk is not checked.
- Programs that ignore proxy settings reach the network directly: `ssh`, database clients, raw sockets, and
  some runtimes (rehearse sets `NODE_USE_ENV_PROXY=1`, which only newer Node versions honour; on older ones
  the built-in `fetch` ignores the proxy). Non-HTTP traffic (raw TCP/UDP, DNS lookups) is not captured at all.
- Programs that do not trust the CA variables, or pin certificates, fail their HTTPS calls instead of being
  recorded in full; you see a refused CONNECT to host:port and a warning that the contents are unknown.
  rehearse never adds its CA to the OS trust store, so OS-store clients (PowerShell 7, .NET) cannot be previewed.
- Windows PowerShell 5.1 (`powershell.exe`) web cmdlets (`Invoke-WebRequest`, `Invoke-RestMethod`, `WebClient`)
  ignore `HTTP_PROXY`/`HTTPS_PROXY` and use the system proxy settings, so their requests go out directly and are
  not seen at all. Preflight warns about this (and `--strict` refuses).
- Secret redaction of command lines and program output is pattern based and can miss a secret printed with
  no recognisable context.
- Home redirection is done with environment variables only. Programs that ask the OS for the user folder
  directly still use the real one. Per-user installs (for example `pip install --user`) are not visible to the
  command while home is redirected; use `--real-home` if it needs them, and the report will say so.
- Anything a child process does outside these: the registry, system services, other machines, IPC.
- Processes the command leaves running are killed when it exits (process group on Linux/macOS, job object on
  Windows). A process that leaves its group (`setsid`) or is started by another service escapes this.
- Empty directories are not tracked. Responses in `--net reads` mode are held in memory in full.
- Git in the rehearsal only reaches what is described in step 1 of "What `run` does". A copied `.git` folder
  still lists the repository's other linked worktrees by their real paths, so `git worktree remove` given the
  real path of one of them deletes that real folder, like any other write outside the copy.
- Network requests are recorded, never replayed.

## Roadmap

- Container backend for `run` (real file and network isolation where Docker or Podman is available).
- HTTP/SSE (streamable HTTP) downstream MCP servers in the gate.
- Replay of approved, recorded HTTP requests, with the same ticket and approval flow as the gate.

## License

MIT, see `LICENSE`.
