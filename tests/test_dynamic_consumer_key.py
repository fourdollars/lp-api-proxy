import importlib
import os
import unittest


class DynamicConsumerKeyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved_env = dict(os.environ)
        os.environ["PROXY_JWT_SECRET"] = "0123456789abcdef0123456789abcdef"
        os.environ["PROXY_JWT_ENCRYPTION_KEY"] = "uqrbQQAj_ErcRA_DJ0JQcNoeFI-NSBU1MCk9cLI0BZM="
        os.environ["PROXY_ALLOWED_ORIGINS"] = "http://ci.internal:8080,https://ci.example.com"
        os.environ["LP_CONSUMER_KEY"] = "lp-api-proxy"
        os.environ.pop("PROXY_BASE_URL", None)
        import main as main_module

        cls.main = importlib.reload(main_module)

    @classmethod
    def tearDownClass(cls):
        os.environ.clear()
        os.environ.update(cls._saved_env)
        import main as main_module

        importlib.reload(main_module)

    def test_dynamic_consumer_key_uses_client_id_and_origin(self):
        key = self.main._dynamic_consumer_key(
            "concourse-ci", "http://ci.internal:8080/cb?x=1"
        )
        self.assertEqual("concourse-ci (http://ci.internal:8080)", key)

    def test_oauth2_login_origin_must_be_allowlisted(self):
        with self.assertRaises(self.main.HTTPException) as ctx:
            self.main._require_allowed_origin("http://unknown.example/callback")
        self.assertEqual(403, ctx.exception.status_code)

    def test_oauth2_login_requires_absolute_redirect_origin_when_allowlisted(self):
        with self.assertRaises(self.main.HTTPException) as ctx:
            self.main._require_allowed_origin("/relative/callback")
        self.assertEqual(400, ctx.exception.status_code)

    def test_dynamic_consumer_key_defaults_to_lp_consumer_key_base(self):
        key = self.main._dynamic_consumer_key(None, "https://ci.example.com/oauth2/cb")
        self.assertEqual("lp-api-proxy (https://ci.example.com)", key)

    def test_allowed_origins_are_applied_to_cors(self):
        self.assertEqual(
            ["http://ci.internal:8080", "https://ci.example.com"], self.main.origins
        )


if __name__ == "__main__":
    unittest.main()
