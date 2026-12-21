import asyncio
import importlib
import json
import os
import unittest
from urllib.parse import urlencode


def _asgi_post_form(app, path: str, data: dict[str, str], headers=None):
    body = urlencode(data).encode("utf-8")
    raw_headers = [
        (b"content-type", b"application/x-www-form-urlencoded"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("ascii"), v.encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    sent = False
    status_code = None
    resp_headers = {}
    resp_body = bytearray()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin1").lower()] = v.decode("latin1")
        elif message["type"] == "http.response.body":
            resp_body.extend(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return status_code, resp_headers, resp_body.decode("utf-8")


class TokenErrorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = dict(os.environ)
        os.environ["PROXY_JWT_SECRET"] = "0123456789abcdef0123456789abcdef"
        os.environ["PROXY_JWT_ENCRYPTION_KEY"] = (
            "uqrbQQAj_ErcRA_DJ0JQcNoeFI-NSBU1MCk9cLI0BZM="
        )
        os.environ["PROXY_OIDC_CLIENT_ID"] = "grafana"
        os.environ["PROXY_OIDC_CLIENT_SECRET"] = "supersecret"
        os.environ.pop("PROXY_OIDC_CLIENTS", None)
        os.environ.pop("PROXY_OIDC_CLIENTS_B64", None)
        import main as main_module

        cls.main = importlib.reload(main_module)

    @classmethod
    def tearDownClass(cls):
        os.environ.clear()
        os.environ.update(cls._saved_env)
        import main as main_module

        importlib.reload(main_module)

    def test_unsupported_grant_type_returns_rfc6749_json_and_no_store(self):
        status, headers, body = _asgi_post_form(
            self.main.app,
            "/oauth2/token",
            {"grant_type": "password"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("pragma"), "no-cache")
        payload = json.loads(body)
        self.assertEqual(payload["error"], "unsupported_grant_type")
        self.assertIn("error_description", payload)

    def test_invalid_client_secret_returns_401_rfc6749_json(self):
        code = self.main._sign_jwt(
            {
                "typ": "lp-code",
                "client_id": "grafana",
                "redirect_uri": "https://grafana.example.com/login/generic_oauth",
                "user": {
                    "sub": "alice",
                    "username": "alice",
                    "user_id": "alice",
                    "name": "Alice",
                    "groups": [],
                },
                "lp_cred": "dummy",
            },
            120,
        )
        status, headers, body = _asgi_post_form(
            self.main.app,
            "/oauth2/token",
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://grafana.example.com/login/generic_oauth",
                "client_id": "grafana",
                "client_secret": "wrong",
            },
        )
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("cache-control"), "no-store")
        payload = json.loads(body)
        self.assertEqual(payload["error"], "invalid_client")
        self.assertIn("error_description", payload)

    def test_invalid_code_returns_invalid_grant_json(self):
        status, headers, body = _asgi_post_form(
            self.main.app,
            "/oauth2/token",
            {
                "grant_type": "authorization_code",
                "code": "not-a-jwt",
                "client_id": "grafana",
                "client_secret": "supersecret",
            },
        )
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("cache-control"), "no-store")
        payload = json.loads(body)
        self.assertEqual(payload["error"], "invalid_grant")

    def test_success_token_response_sets_no_store_headers(self):
        code = self.main._sign_jwt(
            {
                "typ": "lp-code",
                "client_id": "grafana",
                "redirect_uri": "https://grafana.example.com/login/generic_oauth",
                "user": {
                    "sub": "alice",
                    "username": "alice",
                    "user_id": "alice",
                    "name": "Alice",
                    "groups": ["canonical-oem-enablement"],
                    "email": "alice@example.com",
                    "email_verified": True,
                },
                "lp_cred": "dummy",
            },
            120,
        )
        status, headers, body = _asgi_post_form(
            self.main.app,
            "/oauth2/token",
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://grafana.example.com/login/generic_oauth",
                "client_id": "grafana",
                "client_secret": "supersecret",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("pragma"), "no-cache")
        payload = json.loads(body)
        self.assertIn("access_token", payload)
        self.assertIn("id_token", payload)


if __name__ == "__main__":
    unittest.main()
