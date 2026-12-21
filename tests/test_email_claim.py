import importlib
import os
import unittest
from unittest.mock import MagicMock, patch


class EmailClaimTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = dict(os.environ)
        os.environ["PROXY_JWT_SECRET"] = "0123456789abcdef0123456789abcdef"
        os.environ["PROXY_JWT_ENCRYPTION_KEY"] = "uqrbQQAj_ErcRA_DJ0JQcNoeFI-NSBU1MCk9cLI0BZM="
        import main as main_module

        cls.main = importlib.reload(main_module)

    @classmethod
    def tearDownClass(cls):
        os.environ.clear()
        os.environ.update(cls._saved_env)
        import main as main_module

        importlib.reload(main_module)

    def test_extract_preferred_email_from_me_payload(self):
        email = self.main._lp_extract_preferred_email(
            {
                "preferred_email_address_link": (
                    "https://api.launchpad.net/devel/~alice/+email/"
                    "alice%40example.com"
                )
            }
        )
        self.assertEqual("alice@example.com", email)

    def test_extract_preferred_email_missing_link_returns_none(self):
        self.assertIsNone(self.main._lp_extract_preferred_email({}))

    def test_extract_preferred_email_rejects_malformed_value(self):
        # No "@" in the trailing segment -> not a real email, ignore it.
        email = self.main._lp_extract_preferred_email(
            {
                "preferred_email_address_link": (
                    "https://api.launchpad.net/devel/~alice/+email/not-an-email"
                )
            }
        )
        self.assertIsNone(email)

    def test_userinfo_returns_email_claim_when_present(self):
        token = self.main._sign_jwt(
            {
                "typ": "lp-access",
                "aud": self.main.PROXY_JWT_AUDIENCE,
                "sub": "alice",
                "username": "alice",
                "user_id": "alice",
                "name": "Alice",
                "profile": "https://launchpad.net/~alice",
                "groups": [],
                "groups_full": [],
                "email": "alice@example.test",
                "email_verified": True,
                "lp_cred": "dummy",
            },
            600,
        )
        userinfo = self.main.oauth2_launchpad_userinfo(f"Bearer {token}")
        self.assertEqual("alice@example.test", userinfo["email"])
        self.assertTrue(userinfo["email_verified"])

    def test_userinfo_omits_email_claim_when_absent(self):
        token = self.main._sign_jwt(
            {
                "typ": "lp-access",
                "aud": self.main.PROXY_JWT_AUDIENCE,
                "sub": "bob",
                "username": "bob",
                "user_id": "bob",
                "name": "Bob",
                "profile": "https://launchpad.net/~bob",
                "groups": [],
                "groups_full": [],
                "lp_cred": "dummy",
            },
            600,
        )
        userinfo = self.main.oauth2_launchpad_userinfo(f"Bearer {token}")
        self.assertNotIn("email", userinfo)
        self.assertNotIn("email_verified", userinfo)

    def test_discovery_advertises_email_claim_and_scope(self):
        discovery = self.main.oidc_provider_discovery()
        self.assertIn("email", discovery["claims_supported"])
        self.assertIn("email_verified", discovery["claims_supported"])
        self.assertIn("email", discovery["scopes_supported"])

    def test_lp_fetch_me_warns_when_preferred_email_missing(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "name": "noemail",
            "display_name": "No Email User",
            "memberships_details_collection_link": None,
        }
        with patch.object(self.main.requests, "get", return_value=mock_resp), \
             self.assertLogs(self.main.logger, level="WARNING") as cm:
            user = self.main._lp_fetch_me("tok", "sec", "ck")
        self.assertNotIn("email", user)
        self.assertTrue(any("noemail" in msg and "email" in msg for msg in cm.output))

    def test_lp_fetch_me_does_not_warn_when_preferred_email_present(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "name": "alice",
            "display_name": "Alice",
            "preferred_email_address_link": (
                "https://api.launchpad.net/devel/~alice/+email/alice%40example.com"
            ),
            "memberships_details_collection_link": None,
        }
        with patch.object(self.main.requests, "get", return_value=mock_resp), \
             patch.object(self.main.logger, "warning") as mock_warn:
            user = self.main._lp_fetch_me("tok", "sec", "ck")
        self.assertEqual(user["email"], "alice@example.com")
        mock_warn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
