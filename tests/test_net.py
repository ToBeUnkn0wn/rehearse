import datetime
import ipaddress
import json
import os
import shutil
import ssl
import sys
import unittest

import _support as S

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

POST_CODE = r"""
import json, sys, urllib.request, urllib.error
url = sys.argv[1]
# secrets are assembled at run time so they do not appear in the command line itself
req = urllib.request.Request(url, data=json.dumps({"msg": "hello world", "password": "hun" + "ter2"}).encode(),
                             headers={"Authorization": "Bearer super" + "secret-token-123", "Content-Type": "application/json"},
                             method="POST")
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        print("STATUS", r.status, r.headers.get("X-Rehearse"), r.read().decode())
except urllib.error.HTTPError as e:
    print("STATUS", e.code, e.headers.get("X-Rehearse"))
"""

GET_THEN_POST = r"""
import sys, urllib.request
base = sys.argv[1]
with urllib.request.urlopen(base + "/read", timeout=20) as r:
    print("GET", r.status, r.read().decode())
req = urllib.request.Request(base + "/write", data=b"payload=1", method="POST")
with urllib.request.urlopen(req, timeout=20) as r:
    print("POST", r.status, r.headers.get("X-Rehearse"))
"""

HTTPS_POST = r"""
import json, os, ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
req = urllib.request.Request(sys.argv[1], data=json.dumps({"to": "someone@example.com", "text": "hi there", "api_key": "k-999"}).encode(),
                             headers={"Content-Type": "application/json", "X-Api-Key": "abcdef"}, method="POST")
opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
with opener.open(req, timeout=20) as r:
    print("STATUS", r.status, r.headers.get("X-Rehearse"))
"""


class NetTestBase(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("net")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(self.work)
        with open(os.path.join(self.work, "keep.txt"), "w") as f:
            f.write("unchanged\n")
        self.world = None

    def tearDown(self):
        if self.world is not None:
            self.world.close()
        S.remove(self.root)

    def run_child(self, code, *args, mode="capture", extra=()):
        before = S.tree_hashes(self.work)
        rep, _ = S.run_json(["--net", mode] + list(extra) + ["--", sys.executable, "-c", code] + list(args),
                            self.work, self.home, self.tmp)
        self.assertEqual(before, S.tree_hashes(self.work))
        return rep


class HttpCaptureTest(NetTestBase):
    def test_capture_records_and_sends_nothing(self):
        self.world = S.CountingServer()
        url = "http://127.0.0.1:%d/api/send" % self.world.port
        rep = self.run_child(POST_CODE, url, mode="capture")
        self.assertEqual(self.world.hits, [], "capture mode must not reach the server")
        self.assertIn("STATUS 200 captured", rep["exit"]["stdout_tail"])
        reqs = rep["network"]["requests"]
        self.assertEqual(len(reqs), 1)
        r = reqs[0]
        self.assertEqual(r["method"], "POST")
        self.assertEqual(r["url"], url)
        self.assertEqual(r["verdict"], "captured")
        headers = {k.lower(): v for k, v in r["headers"]}
        self.assertEqual(headers["authorization"], "[redacted %d chars]" % len("Bearer supersecret-token-123"))
        body = json.loads(r["body"])
        self.assertEqual(body["msg"], "hello world")
        self.assertEqual(body["password"], "[redacted 7 chars]")
        # the secret appears nowhere on disk
        with open(rep["saved_to"], encoding="utf-8") as f:
            saved = f.read()
        self.assertNotIn("supersecret", saved)
        self.assertNotIn("hunter2", saved)

    def test_capture_fake_status(self):
        self.world = S.CountingServer()
        url = "http://127.0.0.1:%d/x" % self.world.port
        rep = self.run_child(POST_CODE, url, mode="capture", extra=["--fake-status", "201"])
        self.assertIn("STATUS 201", rep["exit"]["stdout_tail"])
        self.assertEqual(self.world.hits, [])

    def test_block_mode(self):
        self.world = S.CountingServer()
        url = "http://127.0.0.1:%d/api/send" % self.world.port
        rep = self.run_child(POST_CODE, url, mode="block")
        self.assertEqual(self.world.hits, [])
        self.assertIn("STATUS 403", rep["exit"]["stdout_tail"])
        self.assertEqual(rep["network"]["requests"][0]["verdict"], "refused")

    def test_reads_mode_forwards_get_only(self):
        self.world = S.CountingServer()
        base = "http://127.0.0.1:%d" % self.world.port
        rep = self.run_child(GET_THEN_POST, base, mode="reads")
        self.assertEqual([(m, p) for m, p, _ in self.world.hits], [("GET", "/read")])
        out = rep["exit"]["stdout_tail"]
        self.assertIn('GET 200 {"real":"world"}', out)
        self.assertIn("POST 200 captured", out)
        verdicts = [(r["method"], r["verdict"], r.get("upstream_status")) for r in rep["network"]["requests"]]
        self.assertEqual(verdicts, [("GET", "forwarded", 200), ("POST", "captured", None)])


def _throwaway_server_context(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "real-world-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    path = os.path.join(directory, "server.pem")
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path)
    return ctx


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TlsCaptureTest(NetTestBase):
    def test_https_post_is_intercepted_and_not_sent(self):
        self.world = S.CountingServer(_throwaway_server_context(self.root))
        url = "https://127.0.0.1:%d/v1/messages?draft=1" % self.world.port
        rep = self.run_child(HTTPS_POST, url, mode="capture")
        self.assertEqual(self.world.hits, [], "the HTTPS server must get 0 hits")
        self.assertIn("STATUS 200 captured", rep["exit"]["stdout_tail"], rep["exit"]["stderr_tail"])
        self.assertTrue(rep["network"]["tls_intercept"])
        reqs = [r for r in rep["network"]["requests"] if r["method"] != "CONNECT"]
        self.assertEqual(len(reqs), 1)
        r = reqs[0]
        self.assertEqual(r["url"], url)
        body = json.loads(r["body"])
        self.assertEqual(body["to"], "someone@example.com")
        self.assertEqual(body["text"], "hi there")
        self.assertEqual(body["api_key"], "[redacted 5 chars]")
        self.assertEqual(dict((k.lower(), v) for k, v in r["headers"])["x-api-key"], "[redacted 6 chars]")
        self.assertIn("TLS contents visible: yes", "\n".join(rep["containment"]["contained"]))
        # the per-run CA (and its key) are gone after the run
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "rehearse", "shadows", rep["run_id"])))


CURL = shutil.which("curl")


@unittest.skipUnless(HAVE_CRYPTO and CURL, "needs cryptography and curl on PATH")
class CurlTlsTest(NetTestBase):
    def test_curl_https_post_is_previewed(self):
        self.world = S.CountingServer(_throwaway_server_context(self.root))
        url = "https://127.0.0.1:%d/v1/send" % self.world.port
        before = S.tree_hashes(self.work)
        rep, _ = S.run_json(["--", CURL, "-sS", "-X", "POST", url, "-H", "Authorization: Bearer sk-live-CURLSECRET",
                             "-d", "to=a@example.com"], self.work, self.home, self.tmp)
        self.assertEqual(before, S.tree_hashes(self.work))
        self.assertEqual(self.world.hits, [], "the HTTPS server must get 0 hits")
        self.assertEqual(rep["exit"]["code"], 0, rep["exit"]["stderr_tail"])
        reqs = [r for r in rep["network"]["requests"] if r["method"] != "CONNECT"]
        self.assertEqual(len(reqs), 1, rep["network"]["requests"])
        r = reqs[0]
        self.assertEqual((r["method"], r["url"], r["verdict"]), ("POST", url, "captured"))
        self.assertEqual(dict((k.lower(), v) for k, v in r["headers"])["authorization"],
                         "[redacted %d chars]" % len("Bearer sk-live-CURLSECRET"))
        self.assertEqual(r["body"], "to=a@example.com")
        with open(rep["saved_to"], encoding="utf-8") as f:
            self.assertNotIn("CURLSECRET", f.read())
        self.assertIn("CURL_HOME", "\n".join(rep["containment"]["contained"]))


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TlsRejectedTest(NetTestBase):
    def test_client_using_default_store_only_is_reported(self):
        self.world = S.CountingServer(_throwaway_server_context(self.root))
        url = "https://127.0.0.1:%d/v1/send" % self.world.port
        # a client that trusts only the OS/default store: it ignores the CA variables rehearse sets
        code = ("import os, ssl, sys, urllib.request\n"
                "for v in ('SSL_CERT_FILE', 'SSL_CERT_DIR'):\n    os.environ.pop(v, None)\n"
                "ctx = ssl.create_default_context()\n"
                "try:\n"
                "    urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)).open(sys.argv[1], data=b'x=1', timeout=20)\n"
                "except Exception as e:\n    print('CLIENT FAILED', type(e).__name__)\n")
        rep = self.run_child(code, url, mode="capture")
        self.assertEqual(self.world.hits, [])
        self.assertIn("CLIENT FAILED", rep["exit"]["stdout_tail"])
        r = rep["network"]["requests"][0]
        self.assertEqual((r["method"], r["verdict"]), ("CONNECT", "refused"))
        self.assertTrue(r.get("tls_rejected"))
        host = "127.0.0.1:%d" % self.world.port
        for text in (r["note"], "\n".join(rep["warnings"])):
            self.assertIn(host, text)
            self.assertIn("rejected the rehearsal certificate", text)
            self.assertIn("request contents are unknown", text)
            self.assertIn("OS certificate store", text)


class TlsRefusedTest(NetTestBase):
    def test_no_tls_refuses_tunnel_and_says_so(self):
        self.world = S.CountingServer()  # plain server; the tunnel is refused before any TLS happens
        url = "https://127.0.0.1:%d/v1/messages" % self.world.port
        code = ("import sys, urllib.request\n"
                "try:\n    urllib.request.urlopen(sys.argv[1], data=b'x', timeout=20)\n"
                "except Exception as e:\n    print('FAILED', type(e).__name__)\n")
        rep = self.run_child(code, url, mode="capture", extra=["--no-tls"])
        self.assertEqual(self.world.hits, [])
        self.assertIn("FAILED", rep["exit"]["stdout_tail"])
        r = rep["network"]["requests"][0]
        self.assertEqual(r["method"], "CONNECT")
        self.assertEqual(r["verdict"], "refused")
        self.assertIn("contents not visible", r["note"])
        self.assertIn("TLS contents visible: no", "\n".join(rep["containment"]["not_contained"]))


if __name__ == "__main__":
    unittest.main()
