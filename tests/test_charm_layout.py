import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]


class CharmLayoutTest(unittest.TestCase):
    def test_charm_files_exist(self):
        required = [
            "metadata.yaml",
            "config.yaml",
            ".jujuignore",
            "hooks/install",
            "hooks/start",
            "hooks/stop",
            "hooks/config-changed",
            "hooks/secret-changed",
            "hooks/upgrade-charm",
            "hooks/common.sh",
        ]
        for rel in required:
            self.assertTrue((REPO_ROOT / rel).exists(), f"Missing {rel}")

    def test_metadata_has_expected_name(self):
        metadata = (REPO_ROOT / "metadata.yaml").read_text()
        self.assertIn("name: lp-api-proxy", metadata)

    def test_config_has_required_oauth_keys(self):
        cfg = yaml.safe_load((REPO_ROOT / "config.yaml").read_text())
        options = cfg.get("options", {})
        for key in (
            "proxy-base-url",
            "proxy-oidc-client-id",
            "proxy-oidc-client-secret",
            "proxy-oidc-clients",
            "proxy-jwt-secret",
            "proxy-jwt-encryption-key",
            "allowed-origins",
        ):
            self.assertIn(key, options, f"Missing {key} in config.yaml")
        self.assertEqual(options["proxy-oidc-clients"]["type"], "secret")
        self.assertNotIn("default", options["proxy-oidc-clients"])
        self.assertEqual(options["proxy-oidc-client-id"]["default"], "")
        self.assertEqual(options["proxy-jwt-audience"]["default"], "lp-api-proxy")
        self.assertEqual(options["proxy-refresh-ttl-seconds"]["default"], 2592000)

    def test_proxy_options_retired_from_config_yaml(self):
        cfg = yaml.safe_load((REPO_ROOT / "config.yaml").read_text())
        options = cfg.get("options", {})
        for retired in ("http-proxy", "https-proxy", "no-proxy"):
            self.assertNotIn(retired, options, f"{retired} should be retired from config.yaml")

    def test_common_hook_supports_proxy_envs(self):
        common = (REPO_ROOT / "hooks/common.sh").read_text()
        self.assertIn("JUJU_CHARM_HTTP_PROXY", common)
        self.assertIn("JUJU_CHARM_HTTPS_PROXY", common)
        self.assertIn("JUJU_CHARM_NO_PROXY", common)
        self.assertIn("HTTP_PROXY", common)
        self.assertIn("HTTPS_PROXY", common)
        self.assertIn("NO_PROXY", common)
        self.assertIn("PROXY_ALLOWED_ORIGINS", common)
        for retired in ("config http-proxy", "config https-proxy", "config no-proxy"):
            self.assertNotIn(retired, common)

    def test_destructive_charmcraft_workflows_match_charmcraft_base(self):
        charmcraft = (REPO_ROOT / "charmcraft.yaml").read_text()
        self.assertIn("base: ubuntu@24.04", charmcraft)
        for rel in (".github/workflows/test.yaml", ".github/workflows/publish.yaml"):
            workflow = (REPO_ROOT / rel).read_text()
            if "charmcraft pack --destructive-mode" in workflow:
                self.assertIn("runs-on: ubuntu-24.04", workflow, f"{rel} must pin ubuntu-24.04")
                self.assertNotIn("runs-on: ubuntu-latest", workflow, f"{rel} must not use ubuntu-latest")


class CharmProxyEnvTest(unittest.TestCase):
    def _run_common(
        self,
        script: str,
        env_overrides: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "JUJU_CHARM_DIR": str(REPO_ROOT),
        }
        if env_overrides:
            env.update(env_overrides)
        return subprocess.run(
            ["bash", "-c", script],
            env=env,
            text=True,
            capture_output=True,
            check=check,
        )

    def _parse_env_file(self, path: Path) -> dict[str, str]:
        result: dict[str, str] = {}
        for line in path.read_text().splitlines():
            if not line or "=" not in line:
                continue
            key, value = line.split("=", 1)
            result[key] = value
        return result

    def test_apply_proxy_env_reads_juju_charm_proxy_vars(self):
        script = f"""
        source "{REPO_ROOT}/hooks/common.sh"
        apply_proxy_env
        printf 'HTTP_PROXY=%s\\n' "${{HTTP_PROXY:-}}"
        printf 'http_proxy=%s\\n' "${{http_proxy:-}}"
        printf 'HTTPS_PROXY=%s\\n' "${{HTTPS_PROXY:-}}"
        printf 'https_proxy=%s\\n' "${{https_proxy:-}}"
        printf 'NO_PROXY=%s\\n' "${{NO_PROXY:-}}"
        printf 'no_proxy=%s\\n' "${{no_proxy:-}}"
        """
        proc = self._run_common(
            script,
            {
                "JUJU_CHARM_HTTP_PROXY": "  http://proxy.example.com:3128  ",
                "JUJU_CHARM_HTTPS_PROXY": "http://proxy.example.com:3128",
                "JUJU_CHARM_NO_PROXY": "localhost,127.0.0.1",
            },
        )
        parsed = dict(line.split("=", 1) for line in proc.stdout.strip().splitlines())
        self.assertEqual(parsed["HTTP_PROXY"], "http://proxy.example.com:3128")
        self.assertEqual(parsed["http_proxy"], "http://proxy.example.com:3128")
        self.assertEqual(parsed["HTTPS_PROXY"], "http://proxy.example.com:3128")
        self.assertEqual(parsed["https_proxy"], "http://proxy.example.com:3128")
        self.assertEqual(parsed["NO_PROXY"], "localhost,127.0.0.1")
        self.assertEqual(parsed["no_proxy"], "localhost,127.0.0.1")

    def test_apply_proxy_env_ignores_empty_and_whitespace_values(self):
        script = f"""
        source "{REPO_ROOT}/hooks/common.sh"
        apply_proxy_env
        for key in HTTP_PROXY http_proxy HTTPS_PROXY https_proxy NO_PROXY no_proxy; do
          if [[ -n "${{!key+x}}" ]]; then
            echo "UNEXPECTED:$key=${{!key}}"
          fi
        done
        """
        proc = self._run_common(
            script,
            {
                "JUJU_CHARM_HTTP_PROXY": "",
                "JUJU_CHARM_HTTPS_PROXY": "   ",
            },
        )
        self.assertEqual(proc.stdout.strip(), "")

    def test_write_env_file_writes_and_clears_juju_proxy_vars(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            state_file = state_dir / "generated-secrets.env"
            env_file = tmp_path / "lp-api-proxy.env"
            script_preamble = f"""
            source "{REPO_ROOT}/hooks/common.sh"
            STATE_DIR="{state_dir}"
            STATE_FILE="{state_file}"
            ENV_FILE="{env_file}"
            config() {{
              case "$1" in
                listen-host) echo "0.0.0.0" ;;
                listen-port) echo "3456" ;;
                proxy-base-url) echo "" ;;
                proxy-oidc-client-id) echo "concourse-ci" ;;
                proxy-oidc-client-secret) echo "" ;;
                proxy-oidc-clients) echo "" ;;
                proxy-jwt-secret) echo "" ;;
                proxy-jwt-encryption-key) echo "" ;;
                proxy-rsa-private-key) echo "" ;;
                proxy-jwt-issuer) echo "" ;;
                proxy-jwt-audience) echo "lp-api-proxy" ;;
                proxy-jwt-ttl-seconds) echo "2592000" ;;
                proxy-refresh-ttl-seconds) echo "2592000" ;;
                proxy-code-ttl-seconds) echo "120" ;;
                login-session-ttl-seconds) echo "600" ;;
                allowed-origins) echo "" ;;
                allow-permission) echo "" ;;
                *) echo "unexpected config key: $1" >&2; return 1 ;;
              esac
            }}
            unit-get() {{
              echo "127.0.0.1"
            }}
            write_env_file
            """

            self._run_common(
                script_preamble,
                {
                    "JUJU_CHARM_HTTP_PROXY": "http://proxy.example.com:3128",
                    "JUJU_CHARM_HTTPS_PROXY": " http://proxy.example.com:3128 ",
                    "JUJU_CHARM_NO_PROXY": "localhost,10.0.0.0/8",
                },
            )
            written = self._parse_env_file(env_file)
            self.assertEqual(written["HTTP_PROXY"], "http://proxy.example.com:3128")
            self.assertEqual(written["http_proxy"], "http://proxy.example.com:3128")
            self.assertEqual(written["HTTPS_PROXY"], "http://proxy.example.com:3128")
            self.assertEqual(written["https_proxy"], "http://proxy.example.com:3128")
            self.assertEqual(written["NO_PROXY"], "localhost,10.0.0.0/8")
            self.assertEqual(written["no_proxy"], "localhost,10.0.0.0/8")

            # Re-running with cleared/empty JUJU_CHARM_*_PROXY removes stale proxy entries.
            self._run_common(
                script_preamble,
                {
                    "JUJU_CHARM_HTTP_PROXY": "",
                    "JUJU_CHARM_HTTPS_PROXY": "   ",
                    "JUJU_CHARM_NO_PROXY": "",
                },
            )
            cleared = self._parse_env_file(env_file)
            for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"):
                self.assertNotIn(key, cleared, f"Stale proxy key {key} should be removed")

    def test_write_env_file_resolves_juju_secret_clients_and_clears_when_unset(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            state_file = state_dir / "generated-secrets.env"
            env_file = tmp_path / "lp-api-proxy.env"
            secret_payload = json.dumps(
                {
                    "client-id-0": "Concourse CI prod",
                    "client-secret-0": "foo",
                    "client-id-1": "Concourse CI stag",
                    "client-secret-1": "bar",
                    "client-id-2": "",
                    "client-secret-2": "",
                }
            )
            script_base = f"""
            source "{REPO_ROOT}/hooks/common.sh"
            STATE_DIR="{state_dir}"
            STATE_FILE="{state_file}"
            ENV_FILE="{env_file}"
            unit-get() {{ echo "127.0.0.1"; }}
            status-set() {{ :; }}
            """
            with_secret = script_base + f"""
            config() {{
              case "$1" in
                listen-host) echo "0.0.0.0" ;;
                listen-port) echo "3456" ;;
                proxy-base-url) echo "https://proxy.example.com" ;;
                proxy-oidc-client-id) echo "concourse-ci" ;;
                proxy-oidc-client-secret) echo "legacy-sec" ;;
                proxy-oidc-clients) echo "secret:abc123" ;;
                proxy-jwt-secret) echo "" ;;
                proxy-jwt-encryption-key) echo "" ;;
                proxy-rsa-private-key) echo "" ;;
                proxy-jwt-issuer) echo "" ;;
                proxy-jwt-audience) echo "lp-api-proxy" ;;
                proxy-jwt-ttl-seconds) echo "2592000" ;;
                proxy-refresh-ttl-seconds) echo "2592000" ;;
                proxy-code-ttl-seconds) echo "120" ;;
                login-session-ttl-seconds) echo "600" ;;
                allowed-origins) echo "https://prod.example.com,https://stag.example.com" ;;
                allow-permission) echo "" ;;
                *) return 1 ;;
              esac
            }}
            secret-get() {{
              printf '%s\\n' '{secret_payload}'
            }}
            write_env_file
            """
            self._run_common(with_secret)
            written = self._parse_env_file(env_file)
            self.assertEqual(written["PROXY_OIDC_CLIENT_ID"], "concourse-ci")
            self.assertEqual(written["PROXY_OIDC_CLIENT_SECRET"], "legacy-sec")
            decoded = json.loads(
                base64.b64decode(written["PROXY_OIDC_CLIENTS_B64"]).decode("utf-8")
            )
            self.assertEqual(
                decoded,
                [
                    {"client_id": "Concourse CI prod", "client_secret": "foo"},
                    {"client_id": "Concourse CI stag", "client_secret": "bar"},
                ],
            )

            # Clearing proxy-oidc-clients removes PROXY_OIDC_CLIENTS_B64 from ENV_FILE.
            without_secret = script_base + """
            config() {
              case "$1" in
                listen-host) echo "0.0.0.0" ;;
                listen-port) echo "3456" ;;
                proxy-base-url) echo "https://proxy.example.com" ;;
                proxy-oidc-client-id) echo "concourse-ci" ;;
                proxy-oidc-client-secret) echo "legacy-sec" ;;
                proxy-oidc-clients) echo "" ;;
                proxy-jwt-secret) echo "" ;;
                proxy-jwt-encryption-key) echo "" ;;
                proxy-rsa-private-key) echo "" ;;
                proxy-jwt-issuer) echo "" ;;
                proxy-jwt-audience) echo "lp-api-proxy" ;;
                proxy-jwt-ttl-seconds) echo "2592000" ;;
                proxy-refresh-ttl-seconds) echo "2592000" ;;
                proxy-code-ttl-seconds) echo "120" ;;
                login-session-ttl-seconds) echo "600" ;;
                allowed-origins) echo "https://prod.example.com" ;;
                allow-permission) echo "" ;;
                *) return 1 ;;
              esac
            }
            write_env_file
            """
            self._run_common(without_secret)
            cleared = self._parse_env_file(env_file)
            self.assertNotIn("PROXY_OIDC_CLIENTS_B64", cleared)

    def test_secret_errors_fail_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            script_template = f"""
            source "{REPO_ROOT}/hooks/common.sh"
            STATE_DIR="{tmp_path / 'state'}"
            STATE_FILE="{tmp_path / 'state' / 'generated-secrets.env'}"
            ENV_FILE="{tmp_path / 'lp-api-proxy.env'}"
            unit-get() {{ echo "127.0.0.1"; }}
            status-set() {{ echo "STATUS:$*"; }}
            config() {{
              case "$1" in
                listen-host) echo "0.0.0.0" ;;
                listen-port) echo "3456" ;;
                proxy-base-url) echo "" ;;
                proxy-oidc-client-id) echo "concourse-ci" ;;
                proxy-oidc-client-secret) echo "" ;;
                proxy-oidc-clients) echo "secret:abc123" ;;
                proxy-jwt-secret) echo "" ;;
                proxy-jwt-encryption-key) echo "" ;;
                proxy-rsa-private-key) echo "" ;;
                proxy-jwt-issuer) echo "" ;;
                proxy-jwt-audience) echo "lp-api-proxy" ;;
                proxy-jwt-ttl-seconds) echo "2592000" ;;
                proxy-refresh-ttl-seconds) echo "2592000" ;;
                proxy-code-ttl-seconds) echo "120" ;;
                login-session-ttl-seconds) echo "600" ;;
                allowed-origins) echo "https://prod.example.com" ;;
                allow-permission) echo "" ;;
                *) return 1 ;;
              esac
            }}
            """
            # 1. secret-get permission failure exits non-zero with grant-secret hint.
            fail_grant = self._run_common(
                script_template + "secret-get() { return 1; }\nwrite_env_file\n",
                check=False,
            )
            self.assertNotEqual(fail_grant.returncode, 0)
            self.assertIn("grant-secret", fail_grant.stderr)

            # 2. Unknown key (typo like clinet-id-0) fails validation.
            bad_key = self._run_common(
                script_template
                + """secret-get() { echo '{"clinet-id-0":"x","client-secret-0":"y"}'; }\nwrite_env_file\n""",
                check=False,
            )
            self.assertNotEqual(bad_key.returncode, 0)
            self.assertIn("unsupported secret key", bad_key.stderr)

            # 3. Missing pair (client-id-0 without client-secret-0) fails validation.
            missing_secret = self._run_common(
                script_template
                + """secret-get() { echo '{"client-id-0":"Concourse CI prod"}'; }\nwrite_env_file\n""",
                check=False,
            )
            self.assertNotEqual(missing_secret.returncode, 0)
            self.assertIn("must both be non-empty", missing_secret.stderr)

    def test_apply_and_restart_blocks_on_invalid_or_empty_allowed_origins(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for bad_origins in ("", "*", "https://ci.example.com/path"):
                script = f"""
                source "{REPO_ROOT}/hooks/common.sh"
                STATE_DIR="{tmp_path / 'state'}"
                STATE_FILE="{tmp_path / 'state' / 'generated-secrets.env'}"
                ENV_FILE="{tmp_path / 'lp-api-proxy.env'}"
                SERVICE_FILE="{tmp_path / 'lp-api-proxy.service'}"
                unit-get() {{ echo "127.0.0.1"; }}
                systemctl() {{ :; }}
                open-port() {{ :; }}
                close-port() {{ :; }}
                status-set() {{ echo "STATUS:$1:$2"; }}
                config() {{
                  case "$1" in
                    listen-host) echo "0.0.0.0" ;;
                    listen-port) echo "3456" ;;
                    proxy-base-url) echo "https://proxy.example.com" ;;
                    proxy-oidc-client-id) echo "concourse-ci" ;;
                    proxy-oidc-client-secret) echo "sec" ;;
                    proxy-oidc-clients) echo "" ;;
                    proxy-jwt-secret) echo "" ;;
                    proxy-jwt-encryption-key) echo "" ;;
                    proxy-rsa-private-key) echo "" ;;
                    proxy-jwt-issuer) echo "" ;;
                    proxy-jwt-audience) echo "lp-api-proxy" ;;
                    proxy-jwt-ttl-seconds) echo "2592000" ;;
                    proxy-refresh-ttl-seconds) echo "2592000" ;;
                    proxy-code-ttl-seconds) echo "120" ;;
                    login-session-ttl-seconds) echo "600" ;;
                    allowed-origins) echo "{bad_origins}" ;;
                    allow-permission) echo "" ;;
                    *) return 1 ;;
                  esac
                }}
                apply_and_restart_or_block
                """
                proc = self._run_common(script)
                self.assertIn("STATUS:blocked:", proc.stdout)
                self.assertFalse((tmp_path / "lp-api-proxy.service").exists())

    def test_write_env_file_persists_and_overrides_rsa_private_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            state_file = state_dir / "generated-secrets.env"
            env_file = tmp_path / "lp-api-proxy.env"
            custom_pem = (
                "-----BEGIN PRIVATE KEY-----\n"
                "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
                "-----END PRIVATE KEY-----\n"
            )
            custom_pem_path = tmp_path / "custom.pem"
            custom_pem_path.write_text(custom_pem)

            def run_write(rsa_config_expr: str) -> dict[str, str]:
                script = f"""
                source "{REPO_ROOT}/hooks/common.sh"
                STATE_DIR="{state_dir}"
                STATE_FILE="{state_file}"
                ENV_FILE="{env_file}"
                unit-get() {{ echo "127.0.0.1"; }}
                status-set() {{ :; }}
                config() {{
                  case "$1" in
                    listen-host) echo "0.0.0.0" ;;
                    listen-port) echo "3456" ;;
                    proxy-base-url) echo "https://proxy.example.com" ;;
                    proxy-oidc-client-id) echo "grafana" ;;
                    proxy-oidc-client-secret) echo "sec" ;;
                    proxy-oidc-clients) echo "" ;;
                    proxy-jwt-secret) echo "" ;;
                    proxy-jwt-encryption-key) echo "" ;;
                    proxy-rsa-private-key) {rsa_config_expr} ;;
                    proxy-jwt-issuer) echo "" ;;
                    proxy-jwt-audience) echo "lp-api-proxy" ;;
                    proxy-jwt-ttl-seconds) echo "2592000" ;;
                    proxy-refresh-ttl-seconds) echo "2592000" ;;
                    proxy-code-ttl-seconds) echo "120" ;;
                    login-session-ttl-seconds) echo "600" ;;
                    allowed-origins) echo "https://grafana.example.com" ;;
                    allow-permission) echo "" ;;
                    *) return 1 ;;
                  esac
                }}
                write_env_file
                """
                self._run_common(script)
                return self._parse_env_file(env_file)

            # 1. Auto-generates a valid PEM and persists it across re-runs.
            first = run_write('echo ""')
            second = run_write('echo ""')
            self.assertIn("PROXY_RSA_PRIVATE_KEY_B64", first)
            self.assertTrue(first["PROXY_RSA_PRIVATE_KEY_B64"])
            self.assertEqual(
                first["PROXY_RSA_PRIVATE_KEY_B64"],
                second["PROXY_RSA_PRIVATE_KEY_B64"],
            )
            decoded_auto = base64.b64decode(
                first["PROXY_RSA_PRIVATE_KEY_B64"], validate=True
            ).decode("utf-8")
            self.assertIn("PRIVATE KEY", decoded_auto)

            # 2. Explicit proxy-rsa-private-key overrides the generated key.
            overridden = run_write(f'cat "{custom_pem_path}"')
            decoded_override = base64.b64decode(
                overridden["PROXY_RSA_PRIVATE_KEY_B64"], validate=True
            ).decode("utf-8")
            self.assertEqual(decoded_override.strip(), custom_pem.strip())

            # 3. Clearing proxy-rsa-private-key falls back to the persisted key.
            fallback = run_write('echo ""')
            self.assertEqual(
                fallback["PROXY_RSA_PRIVATE_KEY_B64"],
                first["PROXY_RSA_PRIVATE_KEY_B64"],
            )

    def test_generate_defaults_upgrades_legacy_state_file_without_rsa_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            state_dir.mkdir(mode=0o700)
            state_file = state_dir / "generated-secrets.env"
            state_file.write_text(
                "PROXY_JWT_SECRET=existing-jwt-secret\n"
                "PROXY_JWT_ENCRYPTION_KEY=existing-fernet-key\n"
            )
            script = f"""
            source "{REPO_ROOT}/hooks/common.sh"
            STATE_DIR="{state_dir}"
            STATE_FILE="{state_file}"
            generate_defaults_if_missing
            """
            self._run_common(script)
            parsed = self._parse_env_file(state_file)
            self.assertEqual(parsed["PROXY_JWT_SECRET"], "existing-jwt-secret")
            self.assertEqual(parsed["PROXY_JWT_ENCRYPTION_KEY"], "existing-fernet-key")
            self.assertTrue(parsed.get("PROXY_RSA_PRIVATE_KEY_B64"))
            decoded = base64.b64decode(
                parsed["PROXY_RSA_PRIVATE_KEY_B64"], validate=True
            ).decode("utf-8")
            self.assertIn("PRIVATE KEY", decoded)


if __name__ == "__main__":
    unittest.main()
