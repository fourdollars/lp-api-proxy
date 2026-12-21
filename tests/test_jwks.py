import base64
import importlib
import os
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _generate_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


class JwksTest(unittest.TestCase):
    def setUp(self):
        self._saved_env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved_env)
        import main as main_module

        importlib.reload(main_module)

    def _reload_main(self, **env_overrides):
        os.environ.pop("PROXY_RSA_PRIVATE_KEY", None)
        os.environ.pop("PROXY_RSA_PRIVATE_KEY_B64", None)
        os.environ.update(env_overrides)
        import main as main_module

        return importlib.reload(main_module)

    def test_same_rsa_key_produces_deterministic_kid(self):
        pem = _generate_pem()
        m1 = self._reload_main(PROXY_RSA_PRIVATE_KEY=pem)
        jwks1 = m1._jwks_document()["keys"][0]

        m2 = self._reload_main(PROXY_RSA_PRIVATE_KEY=pem)
        jwks2 = m2._jwks_document()["keys"][0]

        self.assertEqual(jwks1["kid"], jwks2["kid"])
        self.assertEqual(jwks1["n"], jwks2["n"])
        self.assertEqual(jwks1["e"], jwks2["e"])

    def test_different_rsa_keys_produce_different_kids(self):
        pem1 = _generate_pem()
        pem2 = _generate_pem()
        m1 = self._reload_main(PROXY_RSA_PRIVATE_KEY=pem1)
        kid1 = m1._jwks_document()["keys"][0]["kid"]

        m2 = self._reload_main(PROXY_RSA_PRIVATE_KEY=pem2)
        kid2 = m2._jwks_document()["keys"][0]["kid"]

        self.assertNotEqual(kid1, kid2)

    def test_b64_rsa_key_takes_precedence_over_raw_pem(self):
        pem_raw = _generate_pem()
        pem_b64 = _generate_pem()
        encoded = base64.b64encode(pem_b64.encode("utf-8")).decode("ascii")

        m_b64_only = self._reload_main(PROXY_RSA_PRIVATE_KEY_B64=encoded)
        expected_kid = m_b64_only._jwks_document()["keys"][0]["kid"]

        m_both = self._reload_main(
            PROXY_RSA_PRIVATE_KEY=pem_raw,
            PROXY_RSA_PRIVATE_KEY_B64=encoded,
        )
        actual_kid = m_both._jwks_document()["keys"][0]["kid"]

        self.assertEqual(expected_kid, actual_kid)

    def test_invalid_b64_rsa_key_raises_value_error(self):
        with self.assertRaises(ValueError):
            self._reload_main(PROXY_RSA_PRIVATE_KEY_B64="!!!not-valid-base64!!!")

    def test_jwks_endpoint_sets_cache_control_header(self):
        pem = _generate_pem()
        m = self._reload_main(PROXY_RSA_PRIVATE_KEY=pem)
        resp = m.launchpad_jwks()
        self.assertEqual(resp.headers.get("cache-control"), "public, max-age=300")


if __name__ == "__main__":
    unittest.main()
