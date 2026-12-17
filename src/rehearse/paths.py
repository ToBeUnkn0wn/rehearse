"""Where rehearse keeps its files, plus small JSON helpers."""

import datetime
import json
import os
import secrets
import tempfile
import time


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
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
