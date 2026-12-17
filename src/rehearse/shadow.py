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


def copy_tree(src_root, dst_root, excludes=(), prune=(), max_bytes=None):
    """Copy src_root into dst_root while hashing.

    Returns (snapshot, notes). snapshot maps rel -> entry describing the real
    files at copy time; notes are human-readable warnings (skipped entries).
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
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)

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


def _current_state(path):
    """('missing'|'file'|'link'|'other', sha256 or link target)."""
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
    return "other", None


def _matches(path, kind, sha, target):
    cur_kind, cur = _current_state(path)
    if kind == "link":
        return cur_kind == "link" and cur == target
    return cur_kind == "file" and cur == sha


def find_conflicts(real_root, changes):
    conflicts = []
    for item in changes.get("added", []):
        path = os.path.join(real_root, *item["path"].split("/"))
        if os.path.lexists(path):
            conflicts.append({"path": item["path"], "reason": "exists now in the real directory (it did not at snapshot time)"})
    for key in ("modified", "deleted"):
        for item in changes.get(key, []):
            path = os.path.join(real_root, *item["path"].split("/"))
            target = item.get("old_target")
            if not _matches(path, item.get("old_type", item["type"]), item["old_sha256"], target):
                conflicts.append({"path": item["path"], "reason": "the real file changed since the snapshot"})
    return conflicts


def apply_changes(real_root, store_root, changes):
    """Write recorded changes into real_root. Caller checks conflicts first."""
    done = []
    for key in ("added", "modified"):
        for item in changes.get(key, []):
            dst = os.path.join(real_root, *item["path"].split("/"))
            os.makedirs(os.path.dirname(dst) or real_root, exist_ok=True)
            if os.path.lexists(dst) and (os.path.islink(dst) or item["type"] == "link"):
                os.remove(dst)
            if item["type"] == "link":
                os.symlink(item["target"], dst)
            elif item["type"] == "file":
                src = os.path.join(store_root, *item["path"].split("/"))
                tmp = dst + ".rehearse-tmp"
                shutil.copyfile(src, tmp)
                os.replace(tmp, dst)
            else:
                continue
            done.append(("added" if key == "added" else "modified", item["path"]))
    for item in changes.get("deleted", []):
        dst = os.path.join(real_root, *item["path"].split("/"))
        if os.path.lexists(dst):
            os.remove(dst)
        done.append(("deleted", item["path"]))
    return done
