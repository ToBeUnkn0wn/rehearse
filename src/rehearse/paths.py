"""Where rehearse keeps its files, plus small JSON helpers."""

import datetime
import json
import os
import secrets
import tempfile
import time


PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def make_private_dir(path):
    """Create path (and parents) and make it readable by the owner only on POSIX.

    Runs, tickets and shadow copies hold full arguments, file copies and program output, so other users of
    the machine must not be able to list or read them. Windows keeps its default ACLs (the user profile and
    the temp folder are already private there).
    """
    os.makedirs(path, mode=PRIVATE_DIR_MODE, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, PRIVATE_DIR_MODE)
        except OSError:
            pass
    return path


def open_private(path, mode="w", **kwargs):
    """open() for a new file that only its owner can read (0600 on POSIX)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, PRIVATE_FILE_MODE)
    if os.name != "nt":
        try:
            os.fchmod(fd, PRIVATE_FILE_MODE)  # an existing file keeps its old mode otherwise
        except OSError:
            pass
    return os.fdopen(fd, mode, **kwargs)


def tmp_root():
    """Scratch space for shadow copies: <REHEARSE_TMP or system temp>/rehearse."""
    base = os.environ.get("REHEARSE_TMP") or tempfile.gettempdir()
    return os.path.join(os.path.abspath(base), "rehearse")


def home_root():
    """Saved runs and tickets: REHEARSE_HOME or ~/.rehearse."""
    base = os.environ.get("REHEARSE_HOME") or os.path.join(os.path.expanduser("~"), ".rehearse")
    return os.path.abspath(base)


def shadows_dir():
    return os.path.join(tmp_root(), "shadows")


def runs_dir():
    return os.path.join(home_root(), "runs")


def tickets_dir():
    return os.path.join(home_root(), "tickets")


def new_run_id():
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def write_json_atomic(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp-" + secrets.token_hex(4)
    with open_private(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
