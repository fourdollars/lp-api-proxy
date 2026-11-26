import importlib
import os
import unittest
import urllib.parse
from unittest import mock

import requests


class _FakeResponse:
    def __init__(self, status_code=200, json_data=None, text=""):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def json(self):
        return self._json_data


class GroupsClaimTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["PROXY_JWT_SECRET"] = "0123456789abcdef0123456789abcdef"
        os.environ["PROXY_JWT_ENCRYPTION_KEY"] = "uqrbQQAj_ErcRA_DJ0JQcNoeFI-NSBU1MCk9cLI0BZM="
        import main as main_module

        cls.main = importlib.reload(main_module)

    def test_userinfo_returns_groups_claim(self):
        token = self.main._sign_jwt(
            {
                "typ": "lp-access",
                "aud": self.main.PROXY_JWT_AUDIENCE,
                "sub": "alice",
                "username": "alice",
                "user_id": "alice",
                "name": "Alice",
                "profile": "https://launchpad.net/~alice",
                "groups": ["my-group"],
                "groups_full": ["https://launchpad.net/~my-group"],
                "lp_cred": "dummy",
            },
            600,
        )
        userinfo = self.main.oauth2_launchpad_userinfo(f"Bearer {token}")
        self.assertEqual("alice", userinfo["username"])
        self.assertEqual("alice", userinfo["user_id"])
        self.assertEqual(["my-group"], userinfo["groups"])
        self.assertEqual(
            ["https://launchpad.net/~my-group"], userinfo["groups_full"]
        )

    def test_discovery_advertises_groups_claim(self):
        discovery = self.main.oidc_provider_discovery()
        self.assertIn("username", discovery["claims_supported"])
        self.assertIn("user_id", discovery["claims_supported"])
        self.assertIn("groups", discovery["claims_supported"])
        self.assertIn("groups_full", discovery["claims_supported"])

    def test_groups_full_uses_single_launchpad_url_spec(self):
        names, urls = self.main._extract_groups_from_membership_entry(
            {
                "name": "my-group",
                "self_link": "https://api.launchpad.net/devel/~my-group",
                "web_link": "https://launchpad.net/~my-group",
                "team_link": "https://api.launchpad.net/devel/~my-group",
            }
        )
        self.assertIn("my-group", names)
        self.assertEqual({"https://launchpad.net/~my-group"}, urls)

    def test_fetch_groups_follows_pagination_and_ignores_super_teams(self):
        page1 = "https://api.launchpad.net/devel/~alice/memberships_details"
        page2 = f"{page1}?ws.size=75&ws.start=75"
        super_teams = "https://api.launchpad.net/devel/~alice/super_teams"
        responses = {
            page1: _FakeResponse(
                200,
                {
                    "entries": [
                        {
                            "team_link": "https://api.launchpad.net/devel/~canonical-oem-enablement"
                        }
                    ],
                    "next_collection_link": page2,
                },
            ),
            page2: _FakeResponse(
                200,
                {
                    "entries": [
                        {"team_link": "https://api.launchpad.net/devel/~ubuntu-tw"}
                    ],
                    "next_collection_link": None,
                },
            ),
        }
        called = []

        def fake_get(url, **kwargs):
            called.append((url, kwargs))
            return responses[url]

        me_data = {
            "memberships_details_collection_link": page1,
            "memberships_collection_link": "https://api.launchpad.net/devel/~alice/memberships",
            "super_teams_collection_link": super_teams,
            "team_memberships_collection_link": "https://api.launchpad.net/devel/~alice/team_memberships",
        }
        with mock.patch.object(self.main.requests, "get", side_effect=fake_get):
            groups, groups_full = self.main._lp_fetch_groups("OAuth test", me_data)

        self.assertEqual(["canonical-oem-enablement", "ubuntu-tw"], groups)
        self.assertEqual(
            [
                "https://launchpad.net/~canonical-oem-enablement",
                "https://launchpad.net/~ubuntu-tw",
            ],
            groups_full,
        )
        self.assertEqual([page1, page2], [u for u, _ in called])
        for _, kwargs in called:
            self.assertEqual(
                self.main.LP_REQUEST_TIMEOUT_SECONDS, kwargs.get("timeout")
            )

    def test_fetch_groups_stops_on_cyclic_next_collection_link(self):
        page1 = "https://api.launchpad.net/devel/~alice/memberships_details"
        page2 = f"{page1}?ws.start=75"
        responses = {
            page1: _FakeResponse(
                200,
                {
                    "entries": [
                        {"team_link": "https://api.launchpad.net/devel/~team-a"}
                    ],
                    "next_collection_link": page2,
                },
            ),
            page2: _FakeResponse(
                200,
                {
                    "entries": [
                        {"team_link": "https://api.launchpad.net/devel/~team-b"}
                    ],
                    "next_collection_link": page1,
                },
            ),
        }
        called = []

        def fake_get(url, **kwargs):
            called.append(url)
            if len(called) > 5:
                raise AssertionError("Infinite pagination loop detected")
            return responses[url]

        with mock.patch.object(self.main.requests, "get", side_effect=fake_get):
            groups, _ = self.main._lp_fetch_groups(
                "OAuth test", {"memberships_details_collection_link": page1}
            )

        self.assertEqual(["team-a", "team-b"], groups)
        self.assertEqual([page1, page2], called)

    def test_fetch_groups_logs_warning_on_non_200_response(self):
        page1 = "https://api.launchpad.net/devel/~alice/memberships_details"
        page2 = f"{page1}?ws.start=75"
        responses = {
            page1: _FakeResponse(
                200,
                {
                    "entries": [
                        {"team_link": "https://api.launchpad.net/devel/~team-a"}
                    ],
                    "next_collection_link": page2,
                },
            ),
            page2: _FakeResponse(503, text="Timeout error"),
        }

        with (
            mock.patch.object(
                self.main.requests,
                "get",
                side_effect=lambda url, **kw: responses[url],
            ),
            self.assertLogs(self.main.logger, level="WARNING") as cm,
        ):
            groups, _ = self.main._lp_fetch_groups(
                "OAuth test", {"memberships_details_collection_link": page1}
            )

        self.assertEqual(["team-a"], groups)
        self.assertTrue(any("503" in line and page2 in line for line in cm.output))

    def test_fetch_groups_logs_warning_on_request_exception(self):
        page1 = "https://api.launchpad.net/devel/~alice/memberships_details"
        with (
            mock.patch.object(
                self.main.requests,
                "get",
                side_effect=requests.Timeout("read timed out"),
            ),
            self.assertLogs(self.main.logger, level="WARNING") as cm,
        ):
            groups, groups_full = self.main._lp_fetch_groups(
                "OAuth test", {"memberships_details_collection_link": page1}
            )

        self.assertEqual([], groups)
        self.assertEqual([], groups_full)
        self.assertTrue(
            any(page1 in line and "read timed out" in line for line in cm.output)
        )

    def test_fetch_me_passes_timeout_and_omits_redundant_groups_full(self):
        memberships_url = "https://api.launchpad.net/devel/~alice/memberships_details"
        me_url = f"{self.main.LAUNCHPAD_API}/devel/people/+me"
        responses = {
            me_url: _FakeResponse(
                200,
                {
                    "name": "alice",
                    "display_name": "Alice",
                    "web_link": "https://launchpad.net/~alice",
                    "memberships_details_collection_link": memberships_url,
                },
            ),
            memberships_url: _FakeResponse(
                200,
                {
                    "entries": [
                        {
                            "team_link": "https://api.launchpad.net/devel/~canonical-oem-enablement"
                        }
                    ],
                    "next_collection_link": None,
                },
            ),
        }
        calls = []

        def fake_get(url, **kwargs):
            calls.append((url, kwargs))
            return responses[url]

        with mock.patch.object(self.main.requests, "get", side_effect=fake_get):
            user = self.main._lp_fetch_me("tok", "sec", "consumer")

        self.assertEqual(["canonical-oem-enablement"], user["groups"])
        self.assertNotIn("groups_full", user)
        for _, kwargs in calls:
            self.assertEqual(
                self.main.LP_REQUEST_TIMEOUT_SECONDS, kwargs.get("timeout")
            )

    def test_fetch_me_raises_502_and_logs_on_request_exception(self):
        with (
            mock.patch.object(
                self.main.requests,
                "get",
                side_effect=requests.Timeout("upstream timeout"),
            ),
            self.assertLogs(self.main.logger, level="ERROR") as cm,
            self.assertRaises(self.main.HTTPException) as exc_ctx,
        ):
            self.main._lp_fetch_me("tok", "sec", "consumer")

        self.assertEqual(502, exc_ctx.exception.status_code)
        self.assertTrue(any("upstream timeout" in line for line in cm.output))

    def test_token_omits_groups_full_from_access_token_and_derives_it_in_id_token_and_userinfo(
        self,
    ):
        code = self.main._sign_jwt(
            {
                "typ": "lp-code",
                "client_id": self.main.PROXY_OIDC_CLIENT_ID,
                "redirect_uri": "http://localhost:8080/callback",
                "lp_cred": "dummy",
                "user": {
                    "sub": "chihchun",
                    "username": "chihchun",
                    "user_id": "chihchun",
                    "name": "Rex Tsai",
                    "profile": "https://launchpad.net/~chihchun",
                    "groups": ["canonical-oem-enablement", "oem-tl"],
                },
            },
            120,
        )
        result = self.main.oauth2_launchpad_token(
            grant_type="authorization_code",
            code=code,
            redirect_uri="http://localhost:8080/callback",
            client_id=self.main.PROXY_OIDC_CLIENT_ID,
            client_secret=None,
            code_verifier="verifier",
        )

        access_claims = self.main._verify_jwt(
            result["access_token"], audience=self.main.PROXY_JWT_AUDIENCE
        )
        self.assertEqual(
            ["canonical-oem-enablement", "oem-tl"], access_claims["groups"]
        )
        self.assertNotIn("groups_full", access_claims)

        id_claims = self.main.jwt.decode(
            result["id_token"],
            self.main._get_rsa_private_key()[0].public_key(),
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
        expected_full = [
            "https://launchpad.net/~canonical-oem-enablement",
            "https://launchpad.net/~oem-tl",
        ]
        self.assertEqual(["canonical-oem-enablement", "oem-tl"], id_claims["groups"])
        self.assertEqual(expected_full, id_claims["groups_full"])

        userinfo = self.main.oauth2_launchpad_userinfo(
            f"Bearer {result['access_token']}"
        )
        self.assertEqual(["canonical-oem-enablement", "oem-tl"], userinfo["groups"])
        self.assertEqual(expected_full, userinfo["groups_full"])

    def test_callback_code_jwt_stays_compact_for_93_groups(self):
        session_jwt = self.main._sign_jwt(
            {
                "typ": "lp-login-session",
                "req_token": "req-tok",
                "req_token_secret": "req-sec",
                "oauth_consumer_key": "concourse-ci (https://concourse.example.com)",
                "client_id": self.main.PROXY_OIDC_CLIENT_ID,
                "redirect_uri": "https://concourse.example.com/sky/issuer/callback",
                "state": "state123",
            },
            600,
        )
        teams = [f"team-{i:02d}-abcdefgh" for i in range(93)]
        memberships_url = "https://api.launchpad.net/devel/~chihchun/memberships_details"
        me_url = f"{self.main.LAUNCHPAD_API}/devel/people/+me"
        get_responses = {
            me_url: _FakeResponse(
                200,
                {
                    "name": "chihchun",
                    "display_name": "Rex Tsai",
                    "web_link": "https://launchpad.net/~chihchun",
                    "memberships_details_collection_link": memberships_url,
                },
            ),
            memberships_url: _FakeResponse(
                200,
                {
                    "entries": [
                        {"team_link": f"https://api.launchpad.net/devel/~{name}"}
                        for name in teams
                    ],
                    "next_collection_link": None,
                },
            ),
        }
        access_resp = _FakeResponse(
            200, text="oauth_token=lp-tok&oauth_token_secret=lp-sec"
        )

        with (
            mock.patch.object(self.main.requests, "post", return_value=access_resp),
            mock.patch.object(
                self.main.requests,
                "get",
                side_effect=lambda url, **kw: get_responses[url],
            ),
        ):
            response = self.main.oauth2_launchpad_callback(
                session=session_jwt, oauth_token="req-tok"
            )

        location = response.headers["location"]
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        code = query["code"][0]
        code_claims = self.main._verify_jwt(code)
        self.assertEqual(93, len(code_claims["user"]["groups"]))
        self.assertNotIn("groups_full", code_claims["user"])
        self.assertLess(len(code), 4096)


if __name__ == "__main__":
    unittest.main()
