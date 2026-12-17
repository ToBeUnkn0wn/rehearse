import json
import unittest

import _support  # noqa: F401  (puts src/ on sys.path)
from rehearse import redact


class RedactHeadersTest(unittest.TestCase):
    def test_named_headers(self):
        out = dict(redact.redact_headers([
            ("Authorization", "Bearer abc"),
            ("Proxy-Authorization", "Basic xyz"),
            ("Cookie", "sid=1"),
            ("Set-Cookie", "sid=2; HttpOnly"),
            ("X-Api-Key", "k"),
            ("Content-Type", "application/json"),
        ]))
        self.assertEqual(out["Authorization"], "[redacted 10 chars]")
        self.assertEqual(out["Proxy-Authorization"], "[redacted 9 chars]")
        self.assertEqual(out["Cookie"], "[redacted 5 chars]")
        self.assertEqual(out["Set-Cookie"], "[redacted 15 chars]")
        self.assertEqual(out["X-Api-Key"], "[redacted 1 chars]")
        self.assertEqual(out["Content-Type"], "application/json")

    def test_headers_containing_words(self):
        out = dict(redact.redact_headers([
            ("X-Auth-Token", "t0k3n"), ("X-Client-Secret", "s"), ("X-Signing-KEY", "kk"), ("Accept", "*/*"),
        ]))
        self.assertEqual(out["X-Auth-Token"], "[redacted 5 chars]")
        self.assertEqual(out["X-Client-Secret"], "[redacted 1 chars]")
        self.assertEqual(out["X-Signing-KEY"], "[redacted 2 chars]")
        self.assertEqual(out["Accept"], "*/*")


class RedactBodyTest(unittest.TestCase):
    def test_json_nested(self):
        body = json.dumps({
            "user": "ana", "password": "pw123",
            "auth": {"access_token": "AT", "client_secret": "CS", "scope": "read"},
            "items": [{"api_key": "K1", "name": "x"}],
            "max_tokens": 100, "token": {"nested": True},
        }).encode()
        res = redact.prepare_body(body, "application/json", len(body))
        out = json.loads(res["body"])
        self.assertEqual(out["user"], "ana")
        self.assertEqual(out["password"], "[redacted 5 chars]")
        self.assertTrue(out["auth"].startswith("[redacted"))  # "auth" itself is a sensitive name
        self.assertEqual(out["items"][0]["api_key"], "[redacted 2 chars]")
        self.assertEqual(out["items"][0]["name"], "x")
        self.assertEqual(out["max_tokens"], 100)
        self.assertEqual(out["token"], "[redacted %d chars]" % len('{"nested": true}'))
        self.assertEqual(res["body_length"], len(body))

    def test_json_field_inside_non_sensitive_parent(self):
        body = json.dumps({"data": {"access_token": "AT", "refresh_token": "RT", "id": 7}}).encode()
        out = json.loads(redact.prepare_body(body, "application/json", len(body))["body"])
        self.assertEqual(out["data"], {"access_token": "[redacted 2 chars]", "refresh_token": "[redacted 2 chars]", "id": 7})

    def test_form(self):
        body = b"username=ana&password=s3cr%21t&client_secret=abc&note=hello+world"
        res = redact.prepare_body(body, "application/x-www-form-urlencoded", len(body))
        self.assertEqual(res["body"], "username=ana&password=[redacted 6 chars]&client_secret=[redacted 3 chars]&note=hello+world")

    def test_truncated_json_falls_back_to_regex(self):
        text = '{"password": "abc", "data": "' + "x" * 100
        res = redact.prepare_body(text.encode(), "application/json", len(text))
        self.assertIn('"password": "[redacted 3 chars]"', res["body"])

    def test_multipart(self):
        body = (b'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n'
                b'--b\r\nContent-Disposition: form-data; name="title"\r\n\r\nhi\r\n--b--\r\n')
        res = redact.prepare_body(body, "multipart/form-data; boundary=b", len(body))
        self.assertNotIn("hunter2", res["body"])
        self.assertIn("hi", res["body"])

    def test_large_body_is_trimmed_and_true_length_kept(self):
        body = b"a" * (redact.KEEP_BYTES + 5000)
        res = redact.prepare_body(body, "text/plain", len(body))
        self.assertTrue(res["body_truncated"])
        self.assertEqual(res["body_length"], len(body))
        self.assertEqual(res["body_stored"], redact.KEEP_BYTES)

    def test_binary_body(self):
        body = bytes(range(256))
        res = redact.prepare_body(body, "application/octet-stream", len(body))
        self.assertIsNone(res["body"])
        self.assertTrue(res["binary"])

    def test_url(self):
        self.assertEqual(redact.redact_url("https://h/p?access_token=abc&q=1"),
                         "https://h/p?access_token=[redacted 3 chars]&q=1")
        self.assertEqual(redact.redact_url("https://u:pw@h/p"), "https://[redacted 4 chars]@h/p")
        self.assertEqual(redact.redact_url("https://h/p?q=1"), "https://h/p?q=1")


if __name__ == "__main__":
    unittest.main()
