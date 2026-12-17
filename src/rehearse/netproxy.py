"""Local capture proxy on 127.0.0.1.

Modes:
  capture  record every request, send nothing upstream, answer with a fake response
  reads    forward GET/HEAD/OPTIONS for real, capture everything else
  block    record every request and refuse it with 403

HTTPS (CONNECT) is intercepted with a per-run CA when one is given; otherwise
the tunnel is refused and only "TLS connection to host:port" is recorded.
"""

import http.client
import http.server
import json
import socket
import socketserver
import ssl
import sys
import threading
from urllib.parse import urlsplit

from . import redact
from .paths import now_iso

READ_METHODS = {"GET", "HEAD", "OPTIONS"}
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "proxy-connection",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}
BODY_READ_MAX = 64 * 1024 * 1024  # bytes kept in memory per request (the rest is counted and dropped)
UPSTREAM_TIMEOUT = 30


class ProxyConfig:
    def __init__(self, mode, fake_status=200, ca=None, tls_off_reason="install rehearse[tls]"):
        if mode not in ("capture", "reads", "block"):
            raise ValueError("unknown network mode: %r" % mode)
        self.mode = mode
        self.fake_status = fake_status
        self.ca = ca
        self.tls_off_reason = tls_off_reason


class Recorder:
    def __init__(self):
        self._lock = threading.Lock()
        self.items = []

    def add(self, item):
        with self._lock:
            item["seq"] = len(self.items) + 1
            self.items.append(item)

    def update(self, item, drop=(), **fields):
        """Change a recorded item in place (a forwarded request gets its answer later)."""
        with self._lock:
            for key in drop:
                item.pop(key, None)
            item.update(fields)

    def snapshot(self):
        with self._lock:
            return [dict(i) for i in self.items]


def _split_hostport(value, default_port):
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        host = value[1:end]
        rest = value[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        return host, port
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        return host, int(port) if port.isdigit() else default_port
    return value, default_port


def _hostport(host, port, default_port):
    shown = "[%s]" % host if ":" in host else host
    return shown if port == default_port else "%s:%d" % (shown, port)


class _SocketWriter:
    def __init__(self, sock):
        self._sock = sock

    def write(self, data):
        self._sock.sendall(data)
        return len(data)

    def flush(self):
        pass

    def close(self):
        pass


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        # skip HTTPServer.server_bind: its getfqdn() call can stall for seconds on Windows
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

    def handle_error(self, request, client_address):
        if self.debug:
            super().handle_error(request, client_address)


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "rehearse-proxy"
    sys_version = ""
    timeout = 120
    tls_target = None  # (host, port) inside an intercepted tunnel

    def log_message(self, fmt, *args):
        if self.server.debug:
            sys.stderr.write("[rehearse proxy] " + (fmt % args) + "\n")

    def __getattr__(self, name):
        # every HTTP method (including unusual ones) goes to _any
        if name.startswith("do_") and name != "do_CONNECT":
            return self._any
        raise AttributeError(name)

    # -------------------------------------------------------------- helpers

    def _read_body(self):
        """Return (kept_bytes, true_length)."""
        kept = bytearray()
        total = 0
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    break
                try:
                    size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                except ValueError:
                    break
                if size == 0:
                    while True:  # trailers
                        t = self.rfile.readline(65537)
                        if t in (b"\r\n", b"\n", b""):
                            break
                    break
                remaining = size
                while remaining:
                    block = self.rfile.read(min(remaining, 65536))
                    if not block:
                        break
                    remaining -= len(block)
                    total += len(block)
                    if len(kept) < BODY_READ_MAX:
                        kept.extend(block[:BODY_READ_MAX - len(kept)])
                self.rfile.readline(65537)
            return bytes(kept), total
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        remaining = length
        while remaining > 0:
            block = self.rfile.read(min(remaining, 65536))
            if not block:
                break
            remaining -= len(block)
            total += len(block)
            if len(kept) < BODY_READ_MAX:
                kept.extend(block[:BODY_READ_MAX - len(kept)])
        return bytes(kept), total

    def _full_url(self):
        path = self.path
        if path.startswith(("http://", "https://")):
            return path
        if self.tls_target:
            host, port = self.tls_target
            return "https://" + _hostport(host, port, 443) + path
        host = self.headers.get("Host") or "unknown-host"
        return "http://" + host + path

    def _record(self, method, url, body, true_length, verdict, **extra):
        ct = self.headers.get("Content-Type") if self.headers else None
        item = {
            "time": now_iso(),
            "method": method,
            "url": redact.redact_url(url),
            "headers": redact.redact_headers(list(self.headers.items())) if self.headers else [],
            "content_type": ct,
            "verdict": verdict,
        }
        item.update(redact.prepare_body(body, ct, true_length))
        item.update(extra)
        self.server.recorder.add(item)
        return item

    def _send(self, status, body, extra_headers, content_type="application/json"):
        self.send_response(status)
        for k, v in extra_headers:
            self.send_header(k, v)
        no_body = self.command == "HEAD" or status in (204, 304) or 100 <= status < 200
        if not no_body:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        elif status not in (204, 304) and not 100 <= status < 200:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not no_body:
            self.wfile.write(body)

    # -------------------------------------------------------------- methods

    def _any(self):
        cfg = self.server.cfg
        method = self.command
        body, true_length = self._read_body()
        url = self._full_url()
        if cfg.mode == "block":
            self._record(method, url, body, true_length, "refused")
            self._send(403, json.dumps({"rehearse": "blocked"}).encode(), [("X-Rehearse", "blocked")])
            return
        if cfg.mode == "reads" and method in READ_METHODS:
            self._forward(method, url, body, true_length)
            return
        self._record(method, url, body, true_length, "captured")
        self._send(cfg.fake_status, json.dumps({"rehearse": "captured"}).encode(), [("X-Rehearse", "captured")])

    def _targets_this_proxy(self, host, port):
        """True if host:port is this proxy itself (forwarding there would loop until the run ends)."""
        if port != self.server.server_address[1]:
            return False
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return False
        own = {self.server.server_address[0], "0.0.0.0", "::", "::ffff:127.0.0.1"}
        return any(info[4][0] in own for info in infos)

    def _forward(self, method, url, body, true_length):
        parts = urlsplit(url)
        scheme = parts.scheme or "http"
        try:
            host = parts.hostname or ""
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError:  # a port that is not a number
            host, port = "", 0
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        if not host or self._targets_this_proxy(host, port):
            self._record(method, url, body, true_length, "refused",
                         note="not forwarded: the request was addressed to the rehearse proxy itself"
                         if host else "not forwarded: no host in the request")
            self._send(403, json.dumps({"rehearse": "refused"}).encode(), [("X-Rehearse", "refused")])
            return
        # recorded before anything is sent: a request that goes out but never gets an answer (the client gave
        # up, the run ended) must still be in the report
        item = self._record(method, url, body, true_length, "forwarded-no-answer",
                            note="sent upstream; no answer was received before the run ended")
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=UPSTREAM_TIMEOUT,
                                                   context=ssl.create_default_context())
            else:
                conn = http.client.HTTPConnection(host, port, timeout=UPSTREAM_TIMEOUT)
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            has_host = False
            for k, v in self.headers.items():
                lk = k.lower()
                if lk in HOP_BY_HOP or lk == "content-length":
                    continue
                if lk == "host":
                    has_host = True
                conn.putheader(k, v)
            if not has_host:
                conn.putheader("Host", _hostport(host, port, 443 if scheme == "https" else 80))
            if body or self.headers.get("Content-Length") is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body or None)
            resp = conn.getresponse()
            data = resp.read()
            status, reason, resp_headers = resp.status, resp.reason, resp.getheaders()
            conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            self.server.recorder.update(item, verdict="forward-failed", error=str(exc),
                                        note="the request may have reached the server before the error")
            self._send(502, json.dumps({"rehearse": "forward failed", "error": str(exc)}).encode(),
                       [("X-Rehearse", "forward-failed")])
            return
        self.server.recorder.update(item, drop=("note",), verdict="forwarded", upstream_status=status)
        self.send_response(status, reason)
        for k, v in resp_headers:
            lk = k.lower()
            if lk in HOP_BY_HOP or lk == "content-length":
                continue
            self.send_header(k, v)
        self.send_header("X-Rehearse", "forwarded")
        if method == "HEAD":
            length = dict((k.lower(), v) for k, v in resp_headers).get("content-length")
            if length is not None:
                self.send_header("Content-Length", length)
            self.end_headers()
            return
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if status not in (204, 304):
            self.wfile.write(data)

    def do_CONNECT(self):
        cfg = self.server.cfg
        host, port = _split_hostport(self.path, 443)
        where = _hostport(host, port, -1)
        if cfg.ca is None:
            self._record("CONNECT", where, b"", 0, "refused",
                         note="TLS connection to %s (contents not visible, %s)" % (where, cfg.tls_off_reason))
            self._send(403, b'{"rehearse":"tls not intercepted"}', [("X-Rehearse", "refused")])
            self.close_connection = True
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        try:
            ctx = cfg.ca.server_context(host)
        except (ValueError, TypeError, UnicodeError) as exc:  # a host name the certificate library rejects
            self._record("CONNECT", where, b"", 0, "refused", error=str(exc),
                         note="HTTPS to %s: no rehearsal certificate can be made for this host name, so the "
                              "tunnel was closed (nothing was sent upstream)." % where)
            self.close_connection = True
            return
        try:
            tls_sock = ctx.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            self._record("CONNECT", where, b"", 0, "refused", tls_rejected=True, error=str(exc),
                         note="HTTPS to %s: the program rejected the rehearsal certificate, so the request contents "
                              "are unknown (nothing was sent upstream). This is expected for programs that use the "
                              "OS certificate store (PowerShell 7 Invoke-WebRequest, .NET HttpClient, Schannel builds) or that "
                              "pin certificates." % where)
            self.close_connection = True
            return
        self.connection = tls_sock
        self.rfile = tls_sock.makefile("rb", -1)
        self.wfile = _SocketWriter(tls_sock)
        self.tls_target = (host, port)
        self.close_connection = False
        try:
            while not self.close_connection:
                self.handle_one_request()
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.close_connection = True
            try:
                tls_sock.close()
            except OSError:
                pass


class CaptureProxy:
    def __init__(self, mode="capture", fake_status=200, ca=None, debug=False, tls_off_reason="install rehearse[tls]"):
        self.cfg = ProxyConfig(mode, fake_status, ca, tls_off_reason)
        self.recorder = Recorder()
        self.debug = debug
        self._server = None
        self._thread = None

    def start(self):
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.cfg = self.cfg
        self._server.recorder = self.recorder
        self._server.debug = self.debug
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.2},
                                        name="rehearse-proxy", daemon=True)
        self._thread.start()
        return self

    @property
    def port(self):
        return self._server.server_address[1]

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(5)
            self._server = None

    def requests(self):
        return self.recorder.snapshot()
