import base64
import hashlib
import importlib
import json
import os
import unittest
from unittest import mock

from fastapi import Request


def _reload_main(env_overrides: dict[str, str | None]):
    base_env = {
        "PROXY_JWT_SECRET": "0123456789abcdef0123456789abcdef",
        "PROXY_JWT_ENCRYPTION_KEY": "uqrbQQAj_ErcRA_DJ0JQcNoeFI-NSBU1MCk9cLI0BZM=",
    }
    for key in (
        "PROXY_BASE_URL",
        "PROXY_ALLOWED_ORIGINS",
        "PROXY_OIDC_CLIENT_ID",
        "PROXY_OIDC_CLIENT_SECRET",
        "PROXY_OIDC_CLIENTS",
        "PROXY_OIDC_CLIENTS_B64",
    ):
        os.environ.pop(key, None)
    os.environ.update(base_env)
    for key, val in env_overrides.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    import main as main_module

    return importlib.reload(main_module)


def _make_request(base_url: str = "https://proxy.example.com") -> Request:
    from urllib.parse import urlsplit

    parsed = urlsplit(base_url)
    host, _, port_str = parsed.netloc.partition(":")
    port = int(port_str) if port_str else (443 if parsed.scheme == "https" else 80)
    scope = {
        "type": "http",
        "scheme": parsed.scheme,
        "server": (host, port),
        "path": "/oauth2/login",
        "root_path": parsed.path.rstrip("/"),
        "headers": [(b"host", parsed.netloc.encode("ascii"))],
        "query_string": b"",
    }
    return Request(scope)


def _pkce_pair(verifier: str = "test-verifier-123"):
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


class MultiOidcClientsTest(unittest.TestCase):
    def setUp(self):
        self._saved_env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved_env)
        import main as main_module

        importlib.reload(main_module)

    def test_cors_origins_rules(self):
        # 1. Both PROXY_ALLOWED_ORIGINS and PROXY_BASE_URL unset -> ["*"]
        m = _reload_main({})
        self.assertEqual(m.origins, ["*"])
        self.assertEqual(m.PROXY_JWT_AUDIENCE, "lp-api-proxy")

        # 2. Only PROXY_BASE_URL set -> [origin(PROXY_BASE_URL)], NOT ["*"]
        m = _reload_main({"PROXY_BASE_URL": "https://proxy.example.com/subpath"})
        self.assertEqual(m.origins, ["https://proxy.example.com"])
        cors_mw = next(
            mw for mw in m.app.user_middleware if mw.cls.__name__ == "CORSMiddleware"
        )
        self.assertEqual(cors_mw.kwargs["allow_origins"], ["https://proxy.example.com"])

        # 3. Both set -> union without duplicates or "*"
        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_ALLOWED_ORIGINS": "https://ci-prod.example.com,https://proxy.example.com/",
            }
        )
        self.assertEqual(
            m.origins,
            ["https://ci-prod.example.com", "https://proxy.example.com"],
        )

        # 4. Wildcard or path in PROXY_ALLOWED_ORIGINS fails fast
        for bad in ("*", "https://ci.example.com/callback", "ftp://ci.example.com"):
            with self.assertRaises(ValueError):
                _reload_main({"PROXY_ALLOWED_ORIGINS": bad})

    def test_load_oidc_clients_union_and_overrides(self):
        clients_json = json.dumps(
            [
                {"client_id": "Concourse CI prod", "client_secret": "foo"},
                {"client_id": "Concourse CI stag", "client_secret": "bar"},
            ]
        )
        b64 = base64.b64encode(clients_json.encode("utf-8")).decode("ascii")
        m = _reload_main(
            {
                "PROXY_OIDC_CLIENT_ID": "concourse-ci",
                "PROXY_OIDC_CLIENT_SECRET": "legacy-secret",
                "PROXY_OIDC_CLIENTS_B64": b64,
            }
        )
        self.assertEqual(
            set(m.OIDC_CLIENTS.keys()),
            {"concourse-ci", "Concourse CI prod", "Concourse CI stag"},
        )
        self.assertTrue(m.OIDC_CLIENTS["concourse-ci"].is_legacy_default)
        self.assertFalse(m.OIDC_CLIENTS["Concourse CI prod"].is_legacy_default)

        # PROXY_OIDC_CLIENT_ID="" disables the default client
        m = _reload_main(
            {
                "PROXY_OIDC_CLIENT_ID": "",
                "PROXY_OIDC_CLIENTS": clients_json,
            }
        )
        self.assertEqual(
            set(m.OIDC_CLIENTS.keys()),
            {"Concourse CI prod", "Concourse CI stag"},
        )

        # Same client_id in PROXY_OIDC_CLIENTS overrides default with warning
        override_json = json.dumps(
            [{"client_id": "concourse-ci", "client_secret": "new-secret"}]
        )
        with self.assertLogs("main", level="WARNING") as cm:
            m = _reload_main(
                {
                    "PROXY_OIDC_CLIENT_ID": "concourse-ci",
                    "PROXY_OIDC_CLIENT_SECRET": "old-secret",
                    "PROXY_OIDC_CLIENTS": override_json,
                }
            )
        self.assertEqual(m.OIDC_CLIENTS["concourse-ci"].client_secret, "new-secret")
        self.assertFalse(m.OIDC_CLIENTS["concourse-ci"].is_legacy_default)
        self.assertTrue(any("overrides" in line for line in cm.output))

    def test_load_oidc_clients_validation_errors(self):
        # Empty client registry is allowed at import time and fails closed on endpoints
        m = _reload_main({"PROXY_ALLOWED_ORIGINS": "https://prod.example.com"})
        self.assertEqual(m.OIDC_CLIENTS, {})
        req = _make_request("https://proxy.example.com")
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="concourse-ci",
                redirect_uri="https://prod.example.com/callback",
            )
        self.assertEqual(ctx.exception.status_code, 500)
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_token(
                grant_type="authorization_code",
                code="dummy",
                client_id="concourse-ci",
                client_secret="foo",
            )
        self.assertEqual(ctx.exception.status_code, 500)

        # Unsupported keys, missing client_secret, duplicates, invalid JSON/base64 fail
        for bad_env in (
            {"PROXY_OIDC_CLIENTS_B64": "not-base64!"},
            {"PROXY_OIDC_CLIENTS": "{bad-json"},
            {"PROXY_OIDC_CLIENTS": json.dumps([{"client_id": "a"}])},
            {
                "PROXY_OIDC_CLIENTS": json.dumps(
                    [{"client_id": "a", "client_secret": "s", "public": True}]
                )
            },
            {
                "PROXY_OIDC_CLIENTS": json.dumps(
                    [
                        {"client_id": "a", "client_secret": "s1"},
                        {"client_id": "a", "client_secret": "s2"},
                    ]
                )
            },
        ):
            with self.assertRaises(ValueError):
                _reload_main(bad_env)

    def test_login_requires_allowed_origins_and_valid_client_id(self):
        clients_json = json.dumps(
            [{"client_id": "Concourse CI prod", "client_secret": "foo"}]
        )
        req = _make_request("https://proxy.example.com")

        # Missing PROXY_ALLOWED_ORIGINS -> HTTP 500 on /oauth2/login
        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_OIDC_CLIENTS": clients_json,
            }
        )
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="Concourse CI prod",
                redirect_uri="https://prod.example.com/sky/issuer/callback",
            )
        self.assertEqual(ctx.exception.status_code, 500)

        # With PROXY_ALLOWED_ORIGINS configured (no default concourse-ci unless set)
        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_ALLOWED_ORIGINS": "https://prod.example.com,https://stag.example.com",
                "PROXY_OIDC_CLIENTS": clients_json,
            }
        )

        # Default concourse-ci is NOT active when PROXY_OIDC_CLIENT_ID is unset -> 400
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="concourse-ci",
                redirect_uri="https://proxy.example.com/example.html",
            )
        self.assertEqual(ctx.exception.status_code, 400)

        # With PROXY_OIDC_CLIENT_ID also configured
        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_ALLOWED_ORIGINS": "https://prod.example.com,https://stag.example.com",
                "PROXY_OIDC_CLIENT_ID": "concourse-ci",
                "PROXY_OIDC_CLIENTS": clients_json,
            }
        )

        # Unknown client_id -> 400
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="unknown-client",
                redirect_uri="https://prod.example.com/sky/issuer/callback",
            )
        self.assertEqual(ctx.exception.status_code, 400)

        # External disallowed origin -> 403
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="Concourse CI prod",
                redirect_uri="https://evil.example.com/callback",
            )
        self.assertEqual(ctx.exception.status_code, 403)

        # Other path under PROXY_BASE_URL (not /example.html) -> 403
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_login(
                request=req,
                client_id="concourse-ci",
                redirect_uri="https://proxy.example.com/other.html",
            )
        self.assertEqual(ctx.exception.status_code, 403)

        # Same-origin <PROXY_BASE_URL>/example.html -> allowed even if not in PROXY_ALLOWED_ORIGINS
        fake_lp_resp = mock.Mock(
            status_code=200, text="oauth_token=req-t&oauth_token_secret=req-s"
        )
        with mock.patch.object(m.requests, "post", return_value=fake_lp_resp):
            resp = m.oauth2_launchpad_login(
                request=req,
                client_id="concourse-ci",
                redirect_uri="https://proxy.example.com/example.html",
            )
            self.assertEqual(resp.status_code, 307)

            # Known multi-client with spaces and allowed origin -> allowed
            resp = m.oauth2_launchpad_login(
                request=req,
                client_id="Concourse CI prod",
                redirect_uri="https://prod.example.com/sky/issuer/callback",
            )
            self.assertEqual(resp.status_code, 307)

    def test_token_endpoint_multi_client_post_basic_and_pkce_restriction(self):
        clients_json = json.dumps(
            [
                {"client_id": "Concourse CI prod", "client_secret": "foo"},
                {"client_id": "Concourse CI stag", "client_secret": "bar"},
            ]
        )
        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_ALLOWED_ORIGINS": "https://prod.example.com,https://stag.example.com",
                "PROXY_OIDC_CLIENT_ID": "concourse-ci",
                "PROXY_OIDC_CLIENT_SECRET": "",
                "PROXY_OIDC_CLIENTS": clients_json,
            }
        )

        # Discovery advertises client_secret_basic as well
        disc = m.oidc_provider_discovery(_make_request("https://proxy.example.com"))
        self.assertEqual(
            disc["token_endpoint_auth_methods_supported"],
            ["client_secret_post", "client_secret_basic", "none"],
        )

        def make_code(cid: str, redirect_uri: str, challenge: str | None = None):
            payload = {
                "typ": "lp-code",
                "client_id": cid,
                "redirect_uri": redirect_uri,
                "oauth_consumer_key": f"{cid} ({redirect_uri})",
                "lp_cred": "dummy",
                "user": {
                    "sub": "alice",
                    "username": "alice",
                    "user_id": "alice",
                    "name": "Alice",
                    "groups": ["team-a"],
                },
            }
            if challenge:
                payload["code_challenge"] = challenge
            return m._sign_jwt(payload, 120)

        # 1. client_secret_post for Concourse CI prod
        code_prod = make_code(
            "Concourse CI prod", "https://prod.example.com/sky/issuer/callback"
        )
        tokens = m.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code_prod,
            redirect_uri="https://prod.example.com/sky/issuer/callback",
            client_id="Concourse CI prod",
            client_secret="foo",
        )
        id_claims = m.jwt.decode(
            tokens["id_token"],
            m._get_rsa_private_key()[0].public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
        self.assertEqual(id_claims["aud"], "Concourse CI prod")

        # 2. Cross-client secret rejected (401)
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_token(
                grant_type="authorization_code",
                code=code_prod,
                redirect_uri="https://prod.example.com/sky/issuer/callback",
                client_id="Concourse CI prod",
                client_secret="bar",
            )
        self.assertEqual(ctx.exception.status_code, 401)

        # 3. client_secret_basic for Concourse CI stag
        code_stag = make_code(
            "Concourse CI stag", "https://stag.example.com/sky/issuer/callback"
        )
        basic_creds = base64.b64encode(b"Concourse CI stag:bar").decode("ascii")
        tokens_stag = m.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code_stag,
            redirect_uri="https://stag.example.com/sky/issuer/callback",
            authorization=f"Basic {basic_creds}",
        )
        id_claims_stag = m.jwt.decode(
            tokens_stag["id_token"],
            m._get_rsa_private_key()[0].public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
        self.assertEqual(id_claims_stag["aud"], "Concourse CI stag")

        # 4. Option A: multi-client entry CANNOT bypass client_secret with PKCE even on example.html
        verifier, challenge = _pkce_pair()
        code_prod_pkce = make_code(
            "Concourse CI prod",
            "https://proxy.example.com/example.html",
            challenge=challenge,
        )
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_token(
                grant_type="authorization_code",
                code=code_prod_pkce,
                redirect_uri="https://proxy.example.com/example.html",
                client_id="Concourse CI prod",
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.status_code, 401)

        # 5. Option A: default concourse-ci CANNOT use PKCE without secret for external origin
        #    (even when PROXY_OIDC_CLIENT_SECRET is empty!)
        code_ext_pkce = make_code(
            "concourse-ci",
            "https://prod.example.com/other.html",
            challenge=challenge,
        )
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_token(
                grant_type="authorization_code",
                code=code_ext_pkce,
                redirect_uri="https://prod.example.com/other.html",
                client_id="concourse-ci",
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.status_code, 401)

        # 6. Option A: default concourse-ci CAN use PKCE without secret ONLY on <PROXY_BASE_URL>/example.html
        code_example = make_code(
            "concourse-ci",
            "https://proxy.example.com/example.html",
            challenge=challenge,
        )
        tokens_example = m.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code_example,
            redirect_uri="https://proxy.example.com/example.html",
            client_id="concourse-ci",
            code_verifier=verifier,
        )

        # 7. Userinfo works with the issued access_token
        ui = m.oauth2_launchpad_userinfo(
            authorization=f"Bearer {tokens_example['access_token']}"
        )
        self.assertEqual(ui["sub"], "alice")

        # 8. Mixing Basic and Form client_secret fails with 400
        with self.assertRaises(m.HTTPException) as ctx:
            m.oauth2_launchpad_token(
                grant_type="authorization_code",
                code=code_stag,
                redirect_uri="https://stag.example.com/sky/issuer/callback",
                client_id="Concourse CI stag",
                client_secret="bar",
                authorization=f"Basic {basic_creds}",
            )
        self.assertEqual(ctx.exception.status_code, 400)

    def test_example_html_omits_hardcoded_client_id_and_works_with_custom_default_client_id(self):
        from pathlib import Path

        html = (Path(__file__).resolve().parents[1] / "static" / "example.html").read_text()
        self.assertNotIn('client_id: "concourse-ci"', html)

        m = _reload_main(
            {
                "PROXY_BASE_URL": "https://proxy.example.com",
                "PROXY_ALLOWED_ORIGINS": "https://ci.example.com",
                "PROXY_OIDC_CLIENT_ID": "custom-concourse",
                "PROXY_OIDC_CLIENT_SECRET": "custom-secret",
            }
        )
        req = _make_request("https://proxy.example.com")
        verifier, challenge = _pkce_pair()
        fake_lp_resp = mock.Mock(
            status_code=200, text="oauth_token=req-t&oauth_token_secret=req-s"
        )
        with mock.patch.object(m.requests, "post", return_value=fake_lp_resp):
            resp = m.oauth2_launchpad_login(
                request=req,
                client_id=None,
                redirect_uri="https://proxy.example.com/example.html",
                code_challenge=challenge,
                code_challenge_method="S256",
            )
        self.assertEqual(resp.status_code, 307)

        code = m._sign_jwt(
            {
                "typ": "lp-code",
                "client_id": "custom-concourse",
                "redirect_uri": "https://proxy.example.com/example.html",
                "code_challenge": challenge,
                "oauth_consumer_key": "custom-concourse (https://proxy.example.com)",
                "lp_cred": "dummy",
                "user": {
                    "sub": "alice",
                    "username": "alice",
                    "user_id": "alice",
                    "name": "Alice",
                    "groups": [],
                },
            },
            120,
        )
        tokens = m.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://proxy.example.com/example.html",
            client_id=None,
            client_secret=None,
            code_verifier=verifier,
        )
        id_claims = m.jwt.decode(
            tokens["id_token"],
            m._get_rsa_private_key()[0].public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
        self.assertEqual(id_claims["aud"], "custom-concourse")


if __name__ == "__main__":
    unittest.main()
