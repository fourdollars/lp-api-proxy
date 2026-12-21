import base64
import hashlib
import importlib
import json
import os
import unittest
from unittest.mock import patch

import jwt
from cryptography.fernet import Fernet


class RefreshTokenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = dict(os.environ)
        cls._fernet_key = Fernet.generate_key().decode()
        os.environ["PROXY_JWT_SECRET"] = "0123456789abcdef0123456789abcdef"
        os.environ["PROXY_JWT_ENCRYPTION_KEY"] = cls._fernet_key
        os.environ["PROXY_OIDC_CLIENT_ID"] = "grafana"
        os.environ["PROXY_OIDC_CLIENT_SECRET"] = "supersecret"
        os.environ["PROXY_REFRESH_TTL_SECONDS"] = "86400"
        os.environ.pop("PROXY_BASE_URL", None)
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

    def _encrypted_cred(self):
        return (
            Fernet(self._fernet_key.encode())
            .encrypt(
                json.dumps(
                    {
                        "oauth_token": "lp-tok",
                        "oauth_token_secret": "lp-sec",
                        "oauth_consumer_key": "grafana (https://stg-cos.oem.canonical.com)",
                    }
                ).encode()
            )
            .decode()
        )

    def _make_code(self, client_id="grafana", redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth", code_challenge=None):
        payload = {
            "typ": "lp-code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "oauth_consumer_key": "grafana (https://stg-cos.oem.canonical.com)",
            "scope": "openid profile email",
            "lp_cred": self._encrypted_cred(),
            "user": {
                "sub": "alice",
                "username": "alice",
                "user_id": "alice",
                "name": "Alice",
                "groups": ["canonical-oem-enablement"],
                "email": "alice@example.com",
                "email_verified": True,
            },
        }
        if code_challenge:
            payload["code_challenge"] = code_challenge
            payload["code_challenge_method"] = "S256"
        return self.main._sign_jwt(payload, 120)

    def test_confidential_authorization_code_issues_compact_refresh_token(self):
        code = self._make_code()
        result = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth",
            client_id="grafana",
            client_secret="supersecret",
        )
        self.assertIn("refresh_token", result)
        rt = result["refresh_token"]
        self.assertLess(len(rt), 700)
        claims = jwt.decode(
            rt,
            os.environ["PROXY_JWT_SECRET"],
            algorithms=["HS256"],
            audience=self.main.PROXY_JWT_AUDIENCE,
        )
        self.assertEqual(claims["typ"], "lp-refresh")
        self.assertEqual(claims["client_id"], "grafana")
        self.assertNotIn("groups", claims)
        self.assertEqual(claims["exp"] - claims["iat"], 86400)

    def test_example_html_pkce_without_secret_omits_refresh_token(self):
        verifier = "test-verifier-value"
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        code = self._make_code(
            redirect_uri="http://localhost:3456/example.html",
            code_challenge=challenge,
        )
        result = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="http://localhost:3456/example.html",
            client_id="grafana",
            client_secret=None,
            code_verifier=verifier,
        )
        self.assertNotIn("refresh_token", result)

    def test_refresh_token_refetches_user_and_rotates_tokens(self):
        code = self._make_code()
        initial = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth",
            client_id="grafana",
            client_secret="supersecret",
        )
        updated_user = {
            "sub": "alice",
            "username": "alice",
            "user_id": "alice",
            "name": "Alice Updated",
            "groups": ["oem-qa"],
            "email": "alice.new@example.com",
            "email_verified": True,
        }
        with patch.object(self.main, "_lp_fetch_me", return_value=updated_user) as mock_fetch:
            refreshed = self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                refresh_token=initial["refresh_token"],
                client_id="grafana",
                client_secret="supersecret",
            )
        mock_fetch.assert_called_once_with(
            "lp-tok", "lp-sec", "grafana (https://stg-cos.oem.canonical.com)"
        )
        self.assertIn("access_token", refreshed)
        self.assertIn("id_token", refreshed)
        self.assertIn("refresh_token", refreshed)
        access_claims = jwt.decode(
            refreshed["access_token"],
            os.environ["PROXY_JWT_SECRET"],
            algorithms=["HS256"],
            audience=self.main.PROXY_JWT_AUDIENCE,
        )
        self.assertEqual(access_claims["groups"], ["oem-qa"])
        self.assertEqual(access_claims["email"], "alice.new@example.com")
        self.assertEqual(access_claims["name"], "Alice Updated")

    def test_refresh_token_supports_basic_auth(self):
        code = self._make_code()
        initial = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth",
            client_id="grafana",
            client_secret="supersecret",
        )
        basic = base64.b64encode(b"grafana:supersecret").decode("ascii")
        user = {
            "sub": "alice",
            "username": "alice",
            "user_id": "alice",
            "name": "Alice",
            "groups": ["canonical-oem-enablement"],
        }
        with patch.object(self.main, "_lp_fetch_me", return_value=user):
            refreshed = self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                refresh_token=initial["refresh_token"],
                authorization=f"Basic {basic}",
            )
        self.assertIn("access_token", refreshed)

    def test_refresh_token_validation_errors(self):
        code = self._make_code()
        initial = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth",
            client_id="grafana",
            client_secret="supersecret",
        )
        # Missing refresh_token
        with self.assertRaises(self.main.OAuthTokenError) as ctx:
            self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                client_id="grafana",
                client_secret="supersecret",
            )
        self.assertEqual(ctx.exception.error, "invalid_request")
        self.assertEqual(ctx.exception.status_code, 400)

        # Missing client_secret
        with self.assertRaises(self.main.OAuthTokenError) as ctx:
            self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                refresh_token=initial["refresh_token"],
                client_id="grafana",
            )
        self.assertEqual(ctx.exception.error, "invalid_client")
        self.assertEqual(ctx.exception.status_code, 401)

        # Passing access_token instead of refresh_token
        with self.assertRaises(self.main.OAuthTokenError) as ctx:
            self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                refresh_token=initial["access_token"],
                client_id="grafana",
                client_secret="supersecret",
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")
        self.assertEqual(ctx.exception.status_code, 400)

        # Wrong client_id bound inside refresh_token
        other_rt = self.main._sign_jwt(
            {
                "typ": "lp-refresh",
                "aud": self.main.PROXY_JWT_AUDIENCE,
                "client_id": "other-client",
                "sub": "alice",
                "scope": "openid profile email",
                "lp_cred": self._encrypted_cred(),
            },
            3600,
        )
        with self.assertRaises(self.main.OAuthTokenError) as ctx:
            self.main.oauth2_launchpad_token(
                grant_type="refresh_token",
                refresh_token=other_rt,
                client_id="grafana",
                client_secret="supersecret",
            )
        self.assertEqual(ctx.exception.error, "invalid_grant")
        self.assertEqual(ctx.exception.status_code, 400)

    def test_refresh_token_maps_launchpad_401_to_invalid_grant_and_502_to_temporarily_unavailable(self):
        code = self._make_code()
        initial = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="https://stg-cos.oem.canonical.com/login/generic_oauth",
            client_id="grafana",
            client_secret="supersecret",
        )
        with patch.object(
            self.main,
            "_lp_fetch_me",
            side_effect=self.main.LaunchpadAuthError(
                status_code=502, detail="Launchpad token revoked"
            ),
        ):
            with self.assertRaises(self.main.OAuthTokenError) as ctx:
                self.main.oauth2_launchpad_token(
                    grant_type="refresh_token",
                    refresh_token=initial["refresh_token"],
                    client_id="grafana",
                    client_secret="supersecret",
                )
        self.assertEqual(ctx.exception.error, "invalid_grant")
        self.assertEqual(ctx.exception.status_code, 400)

        with patch.object(
            self.main,
            "_lp_fetch_me",
            side_effect=self.main.HTTPException(
                status_code=502, detail="Launchpad unavailable"
            ),
        ):
            with self.assertRaises(self.main.OAuthTokenError) as ctx:
                self.main.oauth2_launchpad_token(
                    grant_type="refresh_token",
                    refresh_token=initial["refresh_token"],
                    client_id="grafana",
                    client_secret="supersecret",
                )
        self.assertEqual(ctx.exception.error, "temporarily_unavailable")
        self.assertEqual(ctx.exception.status_code, 502)


if __name__ == "__main__":
    unittest.main()
