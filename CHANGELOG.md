# Changelog

## 0.2.0 (2026-12-17)

Fixes from a security review of 0.1.0. Each fix has a test in `tests/`.

### `rehearse run`
- Git commands in the rehearsal can no longer change the real repository. A `.git` file that points at a git
  dir outside the folder (linked worktree, submodule, `--separate-git-dir`) gets a private git dir in the copy;
  objects are only read from the real repository. `GIT_CEILING_DIRECTORIES` keeps git from finding a
  repository above the copy, and `GIT_DIR`, `GIT_WORK_TREE` and related variables are removed. The
  Containment section says what was done, and says so under NOT contained if it could not be done
  (`--strict` then refuses).
- `--net reads` records a request before it is sent, so a GET that got no answer before the run ended is
  listed (`forwarded-no-answer`). A request addressed to the proxy itself is refused instead of looping.
- A CONNECT to a host name the certificate library rejects is recorded as refused instead of being dropped.
- Redaction uses one name rule everywhere (requests, command lines, program output) and splits camelCase,
  snake_case and kebab-case names into words. Newly caught: `accessToken`, `clientSecret`, `privateKey`,
  `aws_secret_access_key`, `key`, `sig`, `X-Amz-Signature`, `X-Password`, `X-Auth`, `Authentication`, bot
  tokens in URL paths, `AWS_SECRET_ACCESS_KEY=...` in shell strings and `mysql -pPASSWORD`.
- The printed report shows terminal escapes and other control characters as `\u{...}` in program output,
  diffs, URLs and headers. `--json` output is ASCII.
- On Windows, preflight treats root-relative (`\Users\x\out.txt`) and drive-relative (`C:out.txt`) paths as
  outside the copy, so `--strict` refuses them.
- On Windows, a bare program name is found the way `cmd.exe` finds it (the copy first, then `PATH`, with
  `PATHEXT`), so `rehearse run -- build` runs the copy's `build.bat`.
- On Linux and macOS, runs, tickets and shadow folders are created 0700 and their files 0600.

### `rehearse apply`
- Never writes through a symlink or junction in the real folder or to a path that resolves outside it,
  including links created after the run. `--force` does not override this.
- Checks every change first, then deletes, then writes, so a file that became a folder (or the reverse)
  applies. A change that cannot be applied blocks the whole apply before anything is written.
- A case-only rename on a case-insensitive file system is applied as a rename (0.1.0 with `--force` deleted
  the file), and the conflict message names the case difference.
- If a write fails part-way, the changes already written are printed and recorded under `applied`.

### MCP gate and tickets
- The approval preview escapes argument names (newlines included) and ends with a one-line-per-argument
  summary right above the prompt, which also states the number of arguments. An argument can no longer print
  a fake preview.
- A commit lock records its process id. A lock left by a gate that died is recognised as stale, and
  `rehearse discard` can then close the `committing` ticket (it notes that the call may or may not have run).
- Discard takes the commit lock, so it cannot overlap a commit.

### Behaviour changes to know about
- More names are redacted than before (for example any field or flag whose last word is `key`), and a few
  header names that 0.1.0 redacted because they merely contained `token` or `key` (for example
  `X-Token-Id`) are now shown.
- On Windows a program in the current folder now wins over one on `PATH`, as in `cmd.exe`.
- A folder that is inside a git repository (but is not its top level) no longer sees that repository during a
  rehearsal: git commands there fail instead of reaching the real one.
- An argument like `a:b` (one letter, then a colon) counts as a drive-relative path on Windows.
