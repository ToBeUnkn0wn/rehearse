"""Shadow copies: copy a directory, snapshot it, diff it, and apply changes back.

Paths inside snapshots and reports are relative and always use "/".
"""

import difflib
import fnmatch
import hashlib
import os
import shutil
import stat

CHUNK = 1024 * 1024
DIFF_MAX_BYTES = 2 * 1024 * 1024
DIFF_MAX_LINES = 200


class ShadowError(Exception):
    """The working directory cannot be copied (too big, unreadable root, ...)."""


def _is_junction(path):
    if hasattr(os.path, "isjunction"):
        return os.path.isjunction(path)
    if os.name != "nt":
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x400) and not stat.S_ISLNK(st.st_mode)


def _inside(path, root):
    path = os.path.normcase(os.path.abspath(path))
    root = os.path.normcase(os.path.abspath(root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _excluded(rel, name, patterns):
    for p in patterns:
        p = p.rstrip("/\\")
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def iter_tree(root, excludes=(), prune=()):
    """Yield (rel, abs_path, kind) for everything under root, without following links.

    kind: 'dir', 'file', 'link', 'junction', 'other' or 'error'.
    prune: absolute paths that are skipped entirely (rehearse's own folders).
    """
    prune = {os.path.normcase(os.path.abspath(p)) for p in prune}
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        abs_dir = os.path.join(root, *rel_dir.split("/")) if rel_dir else root
        try:
            entries = sorted(os.scandir(abs_dir), key=lambda e: e.name)
        except OSError as exc:
            yield rel_dir, abs_dir, "error:" + str(exc)
            continue
        for e in entries:
            rel = rel_dir + "/" + e.name if rel_dir else e.name
            if _excluded(rel, e.name, excludes):
                continue
            if os.path.normcase(os.path.abspath(e.path)) in prune:
                continue
            try:
                if e.is_symlink():
                    yield rel, e.path, "link"
                elif _is_junction(e.path):
                    yield rel, e.path, "junction"
                elif e.is_dir(follow_symlinks=False):
                    yield rel, e.path, "dir"
                    stack.append(rel)
                elif e.is_file(follow_symlinks=False):
                    yield rel, e.path, "file"
                else:
                    yield rel, e.path, "other"
            except OSError as exc:
                yield rel, e.path, "error:" + str(exc)


def hash_file(path):
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            size += len(block)
            h.update(block)
    return size, h.hexdigest()


def _copy_and_hash(src, dst):
    h = hashlib.sha256()
    size = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            block = fin.read(CHUNK)
            if not block:
                break
            size += len(block)
            h.update(block)
            fout.write(block)
    try:
        shutil.copystat(src, dst, follow_symlinks=False)
    except OSError:
        pass
    return size, h.hexdigest()


def tree_size(root, excludes=(), prune=()):
    total = 0
    for rel, path, kind in iter_tree(root, excludes, prune):
        if kind == "file":
            try:
                total += os.stat(path, follow_symlinks=False).st_size
            except OSError:
                pass
    return total


def copy_tree(src_root, dst_root, excludes=(), prune=(), max_bytes=None, git_entries=None):
    """Copy src_root into dst_root while hashing.

    Returns (snapshot, notes). snapshot maps rel -> entry describing the real
    files at copy time; notes are human-readable warnings (skipped entries).
    git_entries, if a list, collects (rel, kind) for every ".git" file or folder that was copied.
    """
    if max_bytes is not None:
        total = tree_size(src_root, excludes, prune)
        if total > max_bytes:
            raise ShadowError(
                "the working directory holds %.1f MB, above --max-size %.0f MB; "
                "use --exclude GLOB for big folders or raise --max-size"
                % (total / 1e6, max_bytes / 1e6))
    os.makedirs(dst_root, exist_ok=True)
    snapshot = {}
    notes = []
    for rel, path, kind in iter_tree(src_root, excludes, prune):
        dst = os.path.join(dst_root, *rel.split("/"))
        if git_entries is not None and rel.rsplit("/", 1)[-1] == ".git" and kind in ("dir", "file"):
            git_entries.append((rel, kind))
        if kind == "dir":
            os.makedirs(dst, exist_ok=True)
        elif kind == "file":
            try:
                size, digest = _copy_and_hash(path, dst)
            except OSError as exc:
                notes.append("not copied (cannot read): %s (%s)" % (rel, exc.strerror or exc))
                continue
            snapshot[rel] = {"type": "file", "size": size, "sha256": digest}
        elif kind == "link":
            target = os.readlink(path)
            snapshot[rel] = {"type": "link", "target": target, "size": 0, "sha256": None}
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            if not _inside(resolved, src_root):
                notes.append("symlink %s points outside the copy (%s): it was copied as a link, so writes "
                             "through it go to the real target" % (rel, target))
            try:
                os.symlink(target, dst, target_is_directory=os.path.isdir(path))
            except OSError as exc:
                notes.append("symlink not recreated in the copy: %s -> %s (%s)" % (rel, target, exc.strerror or exc))
        elif kind == "junction":
            notes.append("junction not copied (would point outside the copy): %s" % rel)
        elif kind == "other":
            notes.append("special file not copied: %s" % rel)
        else:
            notes.append("could not read %s: %s" % (rel or ".", kind[len("error:"):]))
    return snapshot, notes


# ----------------------------------------------------------------------------- git

GIT_ENV_VARS = ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES"]
_GIT_SKIP_COMMON = {"objects", "worktrees", "modules", "lfs"}
_GIT_SKIP_WORKTREE = {"commondir", "gitdir", "locked"}


def _strip_core_worktree(config_path):
    """Remove core.worktree from a git config file. Returns True if it was there."""
    try:
        with open(config_path, "r", encoding="utf-8", errors="surrogateescape") as f:
            lines = f.readlines()
    except OSError:
        return False
    out, section, removed = [], "", False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            section = stripped.strip("[]").strip().lower()
        elif section == "core" and stripped.split("=", 1)[0].strip().lower() == "worktree":
            removed = True
            continue
        out.append(line)
    if removed:
        with open(config_path, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.writelines(out)
    return removed


def _copy_git_files(src, dst, skip):
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        if name in skip:
            continue
        s, d = os.path.join(src, name), os.path.join(dst, name)
        if os.path.isdir(s) and not os.path.islink(s):
            shutil.copytree(s, d, symlinks=True, dirs_exist_ok=True)
        else:
            shutil.copy2(s, d, follow_symlinks=False)


def _private_git_dir(gitdir, dest):
    """Build a standalone git dir at dest from a linked worktree's or submodule's real git dir.

    Refs, HEAD, index, config and hooks are copied. Objects are not: dest/objects/info/alternates points
    at the real object store, which git only reads (new objects are written into dest).
    """
    common = gitdir
    commondir_file = os.path.join(gitdir, "commondir")
    if os.path.isfile(commondir_file):
        with open(commondir_file, "r", encoding="utf-8") as f:
            common = os.path.normpath(os.path.join(gitdir, f.read().strip()))
    if not os.path.isdir(os.path.join(common, "objects")):
        raise OSError("no objects folder in %s" % common)
    _copy_git_files(common, dest, _GIT_SKIP_COMMON)
    if os.path.normcase(os.path.abspath(common)) != os.path.normcase(os.path.abspath(gitdir)):
        _copy_git_files(gitdir, dest, _GIT_SKIP_WORKTREE | _GIT_SKIP_COMMON)
    os.makedirs(os.path.join(dest, "objects", "info"), exist_ok=True)
    os.makedirs(os.path.join(dest, "objects", "pack"), exist_ok=True)
    with open(os.path.join(dest, "objects", "info", "alternates"), "w", encoding="utf-8", newline="\n") as f:
        f.write(os.path.abspath(os.path.join(common, "objects")).replace("\\", "/") + "\n")
    for name in ("config", "config.worktree"):
        _strip_core_worktree(os.path.join(dest, name))
    return common


def isolate_git(src_root, work, store, git_entries):
    """Make git commands in the copy unable to change the real repository.

    A ".git" folder is copied with the tree, so git already works on the copy (a core.worktree setting,
    which could point back at the real folder, is removed from the copy). A ".git" file (linked worktree,
    submodule, --separate-git-dir) names a git dir by path; when that git dir is outside the copied folder
    the copy gets its own git dir under `store` and its ".git" file is rewritten to point there.

    Returns (contained, not_contained, rewritten). rewritten maps rel -> sha256 of a file this function
    changed in the copy, so the caller can leave it out of the diff (it must never be applied).
    """
    contained, not_contained, rewritten = [], [], {}
    for n, (rel, kind) in enumerate(git_entries):
        real = os.path.join(src_root, *rel.split("/"))
        copied = os.path.join(work, *rel.split("/"))
        if kind == "dir":
            config = os.path.join(copied, "config")
            if _strip_core_worktree(config):
                rewritten[rel + "/config"] = hash_file(config)[1]
                contained.append("%s/config set core.worktree; it was removed in the copy so git works on the copy"
                                 % rel)
            contained.append("the repository folder %s was copied with the folder, so git commands change only "
                             "the copy (changes under %s are listed like other files)" % (rel, rel))
            continue
        try:
            with open(real, "r", encoding="utf-8") as f:
                first = f.readline().strip()
        except (OSError, UnicodeDecodeError) as exc:
            not_contained.append("could not read %s (%s); git commands in the rehearsal may use the real "
                                 "repository it points to" % (rel, exc))
            continue
        if not first.lower().startswith("gitdir:"):
            continue
        target = first[len("gitdir:"):].strip()
        gitdir = os.path.normpath(target if os.path.isabs(target) else os.path.join(os.path.dirname(real), target))
        if _inside(gitdir, src_root) and not os.path.isabs(target):
            continue  # relative and inside the folder: the copy already points at the copied git dir
        try:
            if _inside(gitdir, src_root):
                new_dir = os.path.join(work, os.path.relpath(gitdir, src_root))
                common = gitdir
            else:
                new_dir = os.path.join(store, "%d" % n)
                common = _private_git_dir(gitdir, new_dir)
            with open(copied, "w", encoding="utf-8", newline="\n") as f:
                f.write("gitdir: %s\n" % os.path.abspath(new_dir).replace("\\", "/"))
            rewritten[rel] = hash_file(copied)[1]
        except (OSError, shutil.Error) as exc:
            not_contained.append(
                "%s points at the git dir %s outside the copied folder, and the copy could not get its own "
                "git dir (%s). Git commands in the rehearsal CAN change the real repository there."
                % (rel, gitdir, getattr(exc, "strerror", None) or exc))
            continue
        contained.append(
            "%s points at the git dir %s; the copy got its own git dir (refs, HEAD, index, config; objects are "
            "only read from %s), so git commands change only the copy. Git state changes (commits, branches, "
            "index) are thrown away and never applied." % (rel, gitdir, os.path.join(common, "objects")))
    return contained, not_contained, rewritten


def enclosing_git_repo(path):
    """The nearest folder above `path` (not path itself) that holds a .git entry, or None."""
    cur = os.path.abspath(path)
    while True:
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent
        if os.path.lexists(os.path.join(cur, ".git")):
            return cur


def snapshot_tree(root, excludes=(), prune=()):
    """Hash every file and link under root (same shape as copy_tree's snapshot)."""
    snap = {}
    for rel, path, kind in iter_tree(root, excludes, prune):
        if kind == "file":
            try:
                size, digest = hash_file(path)
            except OSError:
                continue  # unreadable files are skipped by copy_tree as well
            snap[rel] = {"type": "file", "size": size, "sha256": digest}
        elif kind == "link":
            try:
                target = os.readlink(path)
            except OSError:
                target = "?"
            snap[rel] = {"type": "link", "target": target, "size": 0, "sha256": None}
        # junctions are never copied, so they are left out here too
    return snap


def _same(a, b):
    if a["type"] != b["type"]:
        return False
    if a["type"] == "link":
        return a.get("target") == b.get("target")
    return a.get("sha256") == b.get("sha256")


def compare(before, after):
    """Return (added, modified, deleted) lists of rel paths, sorted."""
    added = sorted(k for k in after if k not in before)
    deleted = sorted(k for k in before if k not in after)
    modified = sorted(k for k in after if k in before and not _same(before[k], after[k]))
    return added, modified, deleted


def _is_text(data):
    if b"\x00" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def text_diff(old, new, rel, max_lines=DIFF_MAX_LINES):
    """Unified diff of two byte strings. Returns (lines, truncated) or (None, False) if binary."""
    if old is not None and not _is_text(old):
        return None, False
    if new is not None and not _is_text(new):
        return None, False
    a = old.decode("utf-8").splitlines() if old is not None else []
    b = new.decode("utf-8").splitlines() if new is not None else []
    lines = list(difflib.unified_diff(
        a, b,
        fromfile="a/" + rel if old is not None else "/dev/null",
        tofile="b/" + rel if new is not None else "/dev/null",
        lineterm=""))
    if len(lines) > max_lines:
        return lines[:max_lines], True
    return lines, False


def _read_verified(path, expected_sha):
    """Read a file only if it still has the expected hash."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if hashlib.sha256(data).hexdigest() != expected_sha:
        return None
    return data


def build_changes(real_root, shadow_root, before, after, store_root):
    """Describe every change and save new file contents under store_root for `apply`."""
    added, modified, deleted = compare(before, after)
    out = {"added": [], "modified": [], "deleted": []}

    def store(rel):
        src = os.path.join(shadow_root, *rel.split("/"))
        dst = os.path.join(store_root, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        shutil.copyfile(src, dst)
        if os.name != "nt":
            os.chmod(dst, 0o600)  # stored copies are not redacted: owner only

    def new_bytes(rel, entry):
        if entry["type"] != "file" or entry["size"] > DIFF_MAX_BYTES:
            return None
        with open(os.path.join(shadow_root, *rel.split("/")), "rb") as f:
            return f.read()

    def old_bytes(rel, entry):
        if entry["type"] != "file" or entry["size"] > DIFF_MAX_BYTES:
            return None
        return _read_verified(os.path.join(real_root, *rel.split("/")), entry["sha256"])

    def attach_diff(item, rel, old_entry, new_entry):
        too_big = any(e is not None and e.get("size", 0) > DIFF_MAX_BYTES for e in (old_entry, new_entry))
        if too_big:
            item["diff_note"] = "larger than 2 MB: sizes and hashes only"
            return
        if any(e is not None and e["type"] != "file" for e in (old_entry, new_entry)):
            return
        old = old_bytes(rel, old_entry) if old_entry is not None else None
        if old_entry is not None and old is None:
            item["diff_note"] = "the real file changed since the snapshot: diff not shown"
            return
        new = new_bytes(rel, new_entry) if new_entry is not None else None
        lines, truncated = text_diff(old, new, rel)
        if lines is None:
            item["binary"] = True
            item["diff_note"] = "binary: sizes and hashes only"
            return
        item["diff"] = lines
        if truncated:
            item["diff_truncated"] = True

    for rel in added:
        e = after[rel]
        item = {"path": rel, "type": e["type"], "size": e["size"], "sha256": e["sha256"]}
        if e["type"] == "link":
            item["target"] = e["target"]
        elif e["type"] == "file":
            store(rel)
        attach_diff(item, rel, None, e)
        out["added"].append(item)
    for rel in modified:
        b, a = before[rel], after[rel]
        item = {"path": rel, "type": a["type"], "old_type": b["type"],
                "old_size": b["size"], "old_sha256": b["sha256"],
                "size": a["size"], "sha256": a["sha256"]}
        if a["type"] == "link":
            item["target"] = a["target"]
        elif a["type"] == "file":
            store(rel)
        attach_diff(item, rel, b, a)
        out["modified"].append(item)
    for rel in deleted:
        b = before[rel]
        item = {"path": rel, "type": b["type"], "old_size": b["size"], "old_sha256": b["sha256"]}
        if b["type"] == "link":
            item["old_target"] = b.get("target")
        attach_diff(item, rel, b, None)
        out["deleted"].append(item)
    return out


def list_files(root):
    """Every file under root as {"path", "size"} (used for the redirected home)."""
    files = []
    for rel, path, kind in iter_tree(root):
        if kind in ("file", "link"):
            try:
                size = os.stat(path, follow_symlinks=False).st_size
            except OSError:
                size = -1
            files.append({"path": rel, "size": size})
    return files


# ----------------------------------------------------------------------------- apply

def safe_rel(rel):
    """Reject paths from a (possibly edited) report that could escape the target directory."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return False
    if rel.startswith(("/", "\\")) or (len(rel) > 1 and rel[1] == ":"):
        return False
    parts = rel.replace("\\", "/").split("/")
    return all(p not in ("", ".", "..") for p in parts)


def _is_link_like(path):
    return os.path.islink(path) or _is_junction(path)


def _real_path(real_root, rel):
    return os.path.join(real_root, *rel.split("/"))


def escape_reason(real_root, rel, removed=()):
    """None if writing or deleting real_root/rel stays inside real_root, else why not.

    Every existing folder on the way must be a plain folder: a symlink or junction in the real directory
    would send the write somewhere else. `removed` are paths that apply deletes first (a link that the
    run replaced with a folder). The nearest existing folder must also resolve inside real_root.
    """
    parts = rel.split("/")
    cur = real_root
    for i, part in enumerate(parts[:-1]):
        cur = os.path.join(cur, part)
        if not os.path.lexists(cur):
            break
        if _is_link_like(cur) and "/".join(parts[:i + 1]) not in removed:
            return ("%s is a symlink or junction in the real directory; apply never writes through links"
                    % "/".join(parts[:i + 1]))
    final = _real_path(real_root, rel)
    if _is_junction(final):
        return "%s is a junction in the real directory; apply never writes through links" % rel
    probe = os.path.dirname(final)
    while not os.path.lexists(probe) and os.path.dirname(probe) != probe:
        probe = os.path.dirname(probe)
    if not _inside(os.path.realpath(probe), os.path.realpath(real_root)):
        return "%s resolves outside the real directory (%s)" % (rel, os.path.realpath(probe))
    return None


def _current_state(path):
    """('missing'|'file'|'link'|'dir'|'other', sha256 or link target)."""
    if os.path.islink(path):
        try:
            return "link", os.readlink(path)
        except OSError:
            return "link", None
    if not os.path.lexists(path):
        return "missing", None
    if os.path.isfile(path):
        try:
            return "file", hash_file(path)[1]
        except OSError:
            return "file", None
    if os.path.isdir(path) and not _is_junction(path):
        return "dir", None
    return "other", None


def _matches(path, kind, sha, target):
    cur_kind, cur = _current_state(path)
    if kind == "link":
        return cur_kind == "link" and cur == target
    return cur_kind == "file" and cur == sha


def _same_entry(a, b):
    """True if two paths name the same file (a case-only rename on a case-insensitive file system)."""
    try:
        return os.path.samestat(os.lstat(a), os.lstat(b))
    except (OSError, ValueError):
        return False


def _name_on_disk(path):
    """The name a directory entry really has (differs from `path` only in case on Windows and macOS)."""
    parent, name = os.path.split(path)
    try:
        for entry in os.listdir(parent or "."):
            if entry != name and entry.lower() == name.lower() and _same_entry(os.path.join(parent, entry), path):
                return entry
    except OSError:
        pass
    return name


def _dir_clearable(real_root, rel, deleted):
    """True if every file under the real folder rel is deleted by this apply (so the folder can go)."""
    for sub, _path, kind in iter_tree(_real_path(real_root, rel)):
        if kind == "dir":
            continue
        if kind not in ("file", "link") or rel + "/" + sub not in deleted:
            return False
    return True


def plan_apply(real_root, store_root, changes):
    """Check every change before anything is written.

    Returns (conflicts, blocked, renames). conflicts can be overridden with --force (the real file changed
    since the snapshot); blocked can never be (a write would leave the real directory, a stored copy is
    missing, a non-empty folder is in the way). renames maps an added path to the deleted path that names
    the same real file (a case-only rename on a case-insensitive file system). store_root None skips the
    stored-copy check.
    """
    conflicts, blocked, renames = [], [], {}
    added = changes.get("added", [])
    modified = changes.get("modified", [])
    deleted = changes.get("deleted", [])
    deleted_paths = {i["path"] for i in deleted}

    for item in added:
        path = _real_path(real_root, item["path"])
        if not os.path.lexists(path):
            continue
        partner = next((d["path"] for d in deleted if d["path"] != item["path"]
                        and d["path"].lower() == item["path"].lower()
                        and _same_entry(path, _real_path(real_root, d["path"]))), None)
        if partner is not None:
            renames[item["path"]] = partner

    for item in added + modified + deleted:
        reason = escape_reason(real_root, item["path"], deleted_paths)
        if reason:
            blocked.append({"path": item["path"], "reason": reason})
    if blocked:
        return conflicts, blocked, renames

    for item in added + modified:
        if (store_root is not None and item["type"] == "file"
                and not os.path.isfile(_real_path(store_root, item["path"]))):
            blocked.append({"path": item["path"], "reason": "the stored copy of this file is missing from the run"})
        parts = item["path"].split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            kind, _ = _current_state(_real_path(real_root, prefix))
            if kind == "dir":
                continue
            if kind != "missing" and prefix not in deleted_paths:
                blocked.append({"path": item["path"], "reason": "%s is a %s in the real directory, not a folder"
                                % (prefix, kind)})
            break

    for item in added:
        path = _real_path(real_root, item["path"])
        if item["path"] in renames or not os.path.lexists(path):
            continue
        kind, _ = _current_state(path)
        if kind == "dir":
            if not _dir_clearable(real_root, item["path"], deleted_paths):
                blocked.append({"path": item["path"], "reason": "a folder with other files is in the way in the "
                                                                "real directory"})
            continue
        on_disk = _name_on_disk(path)
        if on_disk != os.path.basename(path):
            reason = ("exists in the real directory as %s (this file system ignores case)" % on_disk)
        else:
            reason = "exists now in the real directory (it did not at snapshot time)"
        conflicts.append({"path": item["path"], "reason": reason})
    for item in modified + deleted:
        path = _real_path(real_root, item["path"])
        target = item.get("old_target")
        if not _matches(path, item.get("old_type", item["type"]), item["old_sha256"], target):
            if _current_state(path)[0] == "dir":
                blocked.append({"path": item["path"], "reason": "is a folder in the real directory now"})
            else:
                conflicts.append({"path": item["path"], "reason": "the real file changed since the snapshot"})
    return conflicts, blocked, renames


def find_conflicts(real_root, changes, store_root=None):
    conflicts, blocked, _ = plan_apply(real_root, store_root, changes)
    return blocked + conflicts


def _make_parents(real_root, rel, removed):
    """Create the missing folders above rel one at a time, re-checking for links before each write."""
    parts = rel.split("/")
    cur = real_root
    for part in parts[:-1]:
        cur = os.path.join(cur, part)
        if _is_link_like(cur):
            raise ShadowError("refused: %s became a link during apply" % cur)
        if not os.path.lexists(cur):
            os.mkdir(cur)
        elif not os.path.isdir(cur):
            raise ShadowError("refused: %s is not a folder" % cur)
    reason = escape_reason(real_root, rel, removed)
    if reason:
        raise ShadowError("refused: " + reason)


def _remove_empty_tree(path):
    """Remove a folder that holds only empty folders (bottom-up rmdir; fails if anything else is left)."""
    for dirpath, dirnames, _files in os.walk(path, topdown=False):
        for d in dirnames:
            os.rmdir(os.path.join(dirpath, d))
    os.rmdir(path)


def apply_changes(real_root, store_root, changes, done=None, renames=None):
    """Write recorded changes into real_root. The caller runs plan_apply first and stops on `blocked`.

    Order: case-only renames, then deletions (deepest first), then writes (parents first), so a file that
    became a folder (or the other way round) works. Every target is re-checked for links just before it is
    written. `done` collects (kind, path) as each change lands, so a failure part-way still says what
    was applied.
    """
    done = [] if done is None else done
    renames = renames or {}
    paired = set(renames.values())
    removed = set()
    items = {i["path"]: (k, i) for k in ("added", "modified") for i in changes.get(k, [])}
    for new, old in sorted(renames.items()):
        reason = escape_reason(real_root, new) or escape_reason(real_root, old)
        if reason:
            raise ShadowError("refused: " + reason)
        os.rename(_real_path(real_root, old), _real_path(real_root, new))
        done.append(("renamed", "%s -> %s" % (old, new)))
    for item in sorted(changes.get("deleted", []), key=lambda i: (-i["path"].count("/"), i["path"])):
        if item["path"] in paired:
            continue
        reason = escape_reason(real_root, item["path"], removed)
        if reason:
            raise ShadowError("refused: " + reason)
        dst = _real_path(real_root, item["path"])
        if os.path.lexists(dst):
            os.remove(dst)
        removed.add(item["path"])
        done.append(("deleted", item["path"]))
    for path in sorted(items, key=lambda p: (p.count("/"), p)):
        key, item = items[path]
        if item["type"] not in ("file", "link"):
            continue
        if path in renames and item["type"] == "file" and _matches(_real_path(real_root, path), "file",
                                                                   item["sha256"], None):
            continue  # the rename already gave it the recorded content
        _make_parents(real_root, path, removed)
        dst = _real_path(real_root, path)
        if os.path.isdir(dst) and not os.path.islink(dst):
            _remove_empty_tree(dst)
        if os.path.lexists(dst) and (os.path.islink(dst) or item["type"] == "link"):
            os.remove(dst)
        if item["type"] == "link":
            os.symlink(item["target"], dst)
        else:
            src = _real_path(store_root, path)
            tmp = dst + ".rehearse-tmp"
            shutil.copyfile(src, tmp)
            os.replace(tmp, dst)
        done.append((key, path))
    return done
