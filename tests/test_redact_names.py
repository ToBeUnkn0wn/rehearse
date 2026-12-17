"""One name rule for every place a secret name can appear (camelCase, snake_case and kebab-case alike)."""

import json
import unittest

import _support  # noqa: F401  (puts src/ on sys.path)
from rehearse import redact


class SecretNameTest(unittest.TestCase):
    def test_request_json_and_form_fields(self):
        body = json.dumps({"accessToken": "AT-FAKE-1111", "clientSecret": "CS-FAKE-2222",
                           "aws_secret_access_key": "AWS-FAKE-3333", "privateKey": "PK-FAKE-4444",
                           "max_tokens": 100, "token_count": 7, "user": "ana"}).encode()
        out = json.loads(redact.prepare_body(body, "application/json", len(body))["body"])
        for k in ("accessToken", "clientSecret", "aws_secret_access_key", "privateKey"):
            self.assertTrue(out[k].startswith("[redacted"), k)
        self.assertEqual((out["max_tokens"], out["token_count"], out["user"]), (100, 7, "ana"))
        form = b"user=a&accessToken=FORM-AT-9999&note=hi"
        res = redact.prepare_body(form, "application/x-www-form-urlencoded", len(form))["body"]
        self.assertNotIn("FORM-AT-9999", res)
        self.assertIn("note=hi", res)

    def test_query_parameters_and_url_path(self):
        url = redact.redact_url("http://api.example.test/v1/login?key=AIzaSyFAKEKEY0000000000&sig=SASFAKESIG"
                                "&X-Amz-Signature=deadbeefcafe&page=2")
        for secret in ("AIzaSyFAKEKEY0000000000", "SASFAKESIG", "deadbeefcafe"):
            self.assertNotIn(secret, url)
        self.assertIn("page=2", url)
        url = redact.redact_url("http://api.telegram.org/bot123456:TGFAKETOKEN8888/sendMessage")
        self.assertNotIn("TGFAKETOKEN8888", url)
        self.assertTrue(url.endswith("/sendMessage"))

    def test_headers(self):
        out = dict(redact.redact_headers([("X-Password", "HDR-PW-5555"), ("X-Auth", "HDR-AUTH-6666"),
                                          ("Authentication", "HDR-AUTHN-7777"), ("Accept", "*/*"),
                                          ("Keep-Alive", "timeout=5")]))
        for k in ("X-Password", "X-Auth", "Authentication"):
            self.assertTrue(out[k].startswith("[redacted"), k)
        self.assertEqual((out["Accept"], out["Keep-Alive"]), ("*/*", "timeout=5"))

    def test_command_lines(self):
        cases = [
            (["sh", "-c", "AWS_SECRET_ACCESS_KEY=wJalrFAKEKEY aws s3 ls"], "wJalrFAKEKEY"),
            (["tool", "--accessToken", "AT-CLI-12345"], "AT-CLI-12345"),
            (["curl", "-H", "X-Password: PW-CLI-12345", "https://x"], "PW-CLI-12345"),
            (["mysql", "-u", "root", "-pPASS-CLI-123", "db"], "PASS-CLI-123"),
            (["sh", "-c", "mysql -u root -pPASS-SH-1234 db"], "PASS-SH-1234"),
            (["python", "-c", "Client(clientSecret='CS-CLI-12345')"], "CS-CLI-12345"),
            (["curl", "https://api.telegram.org/bot123456:TGCLITOKEN99/getMe"], "TGCLITOKEN99"),
        ]
        for argv, secret in cases:
            shown, found = redact.redact_argv(argv)
            self.assertNotIn(secret, "\x00".join(shown), argv)
            self.assertTrue(any(secret in f for f in found), argv)
        self.assertEqual(redact.redact_argv(["mysql", "-P", "3306", "-p"])[0], ["mysql", "-P", "3306", "-p"])

    def test_output_and_request_paths_agree(self):
        for name in ("accessToken", "client-secret", "X-Auth", "private_key", "AWS_SECRET_ACCESS_KEY", "sig"):
            self.assertTrue(redact.is_sensitive_field(name), name)
            self.assertTrue(redact.is_sensitive_header(name), name)
        for name in ("max_tokens", "token_type", "author", "monkey", "Content-Type"):
            self.assertFalse(redact.is_sensitive_field(name), name)
            self.assertFalse(redact.is_sensitive_header(name), name)


if __name__ == "__main__":
    unittest.main()
