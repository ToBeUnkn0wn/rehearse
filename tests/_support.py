"""Shared helpers for the tests: import path, scratch folders, running the CLI."""

import hashlib
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import threading
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

# Scratch space: under REHEARSE_TMP when the caller set it (keeps work off a full system drive).
BASE = os.path.join(os.environ.get("REHEARSE_TMP") or os.path.join(ROOT, ".test-scratch"), "tests")


def scratch(name):
    path = os.path.join(BASE, "%s-%s" % (name, uuid.uuid4().hex[:8]))
    os.makedirs(path)
    return path


def remove(path):
    shutil.rmtree(path, ignore_errors=True)


def tree_hashes(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            with open(p, "rb") as f:
                out[os.path.relpath(p, root)] = hashlib.sha256(f.read()).hexdigest()
    return out


def cli_env(home, tmp):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    env["REHEARSE_HOME"] = home
    env["REHEARSE_TMP"] = tmp
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_cli(args, cwd, home, tmp, timeout=120, input_text=None):
    return subprocess.run([sys.executable, "-m", "rehearse"] + list(args), cwd=cwd, env=cli_env(home, tmp),
                          capture_output=True, timeout=timeout, input=(input_text or "").encode("utf-8"))


def run_json(args, cwd, home, tmp, timeout=120):
    res = run_cli(["run", "--json"] + list(args), cwd, home, tmp, timeout)
    if res.returncode != 0:
        raise AssertionError("rehearse run failed (%s):\nstdout:%s\nstderr:%s" % (
            res.returncode, res.stdout.decode("utf-8", "replace"), res.stderr.decode("utf-8", "replace")))
    return json.loads(res.stdout.decode("utf-8")), res


class CountingServer:
    """A local HTTP(S) server standing in for "the real world": it counts every hit."""

    def __init__(self, ssl_context=None):
        self.hits = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _any(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.hits.append((self.command, self.path, body))
                data = b'{"real":"world"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = _any

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def server_bind(self):  # skip the slow getfqdn() of HTTPServer
                socketserver.TCPServer.server_bind(self)
                self.server_name, self.server_port = self.server_address[:2]

        self.httpd = Server(("127.0.0.1", 0), Handler)
        if ssl_context is not None:
            self.httpd.socket = ssl_context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
