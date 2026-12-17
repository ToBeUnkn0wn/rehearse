"""Capture proxy: a request that went out is always recorded; the proxy never forwards to itself."""

import os
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request

import _support as S
from rehearse.netproxy import CaptureProxy

try:
    from rehearse import tls
    HAVE_CRYPTO = tls.available()
except ImportError:
    HAVE_CRYPTO = False


class SilentServer:
    """Accepts a request, reads it, and never answers (a slow or hanging server)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.got = threading.Event()
        self.conns = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        self.conns.append(conn)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        self.got.set()

    def close(self):
        for c in self.conns:
            c.close()
        self.sock.close()


def wait_for(pred, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


class ReadsModeTest(unittest.TestCase):
    def test_get_is_recorded_before_the_answer(self):
        server = SilentServer()
        proxy = CaptureProxy("reads").start()
        client = socket.create_connection(("127.0.0.1", proxy.port))
        try:
            url = "http://127.0.0.1:%d/export?user=all" % server.port
            client.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (url, server.port)).encode())
            self.assertTrue(server.got.wait(10), "the request should have reached the server")
            self.assertTrue(wait_for(lambda: proxy.requests()), "a GET that went out is missing from the report")
            r = proxy.requests()[0]
            self.assertEqual((r["method"], r["url"]), ("GET", url))
            self.assertEqual(r["verdict"], "forwarded-no-answer")
            self.assertIn("no answer", r["note"])
        finally:
            client.close()
            proxy.stop()
            server.close()

    def test_request_to_the_proxy_itself_is_not_forwarded(self):
        proxy = CaptureProxy("reads").start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.url}))
            started = time.time()
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(proxy.url + "/x", timeout=10)
            self.assertEqual(ctx.exception.code, 403)
            self.assertLess(time.time() - started, 5)
            reqs = proxy.requests()
            self.assertEqual(len(reqs), 1, reqs)
            self.assertEqual(reqs[0]["verdict"], "refused")
            self.assertIn("rehearse proxy itself", reqs[0]["note"])
        finally:
            proxy.stop()


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class ConnectBadHostTest(unittest.TestCase):
    def test_host_the_certificate_library_rejects_is_recorded(self):
        root = S.scratch("proxy")
        ca = tls.CertAuthority(os.path.join(root, "ca"), "test")
        proxy = CaptureProxy("capture", ca=ca).start()
        try:
            client = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
            client.sendall("CONNECT exämple.test:443 HTTP/1.1\r\nHost: x\r\n\r\n".encode("utf-8"))
            data = b""
            try:
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            client.close()
            self.assertTrue(wait_for(lambda: proxy.requests()), "the refused tunnel must be recorded")
            r = proxy.requests()[0]
            self.assertEqual((r["method"], r["verdict"]), ("CONNECT", "refused"))
            self.assertIn("no rehearsal certificate", r["note"])
        finally:
            proxy.stop()
            S.remove(root)


if __name__ == "__main__":
    unittest.main()
