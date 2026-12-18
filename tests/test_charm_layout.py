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
            "hooks/upgrade-charm",
            "hooks/common.sh",
        ]
        for rel in required:
            self.assertTrue((REPO_ROOT / rel).exists(), f"Missing {rel}")

    def test_metadata_has_expected_name(self):
        metadata = (REPO_ROOT / "metadata.yaml").read_text()
        self.assertIn("name: lp-api-proxy", metadata)

    def test_config_has_required_oauth_keys(self):
        config = (REPO_ROOT / "config.yaml").read_text()
        self.assertIn("proxy-base-url:", config)
        self.assertIn("proxy-oidc-client-id:", config)
        self.assertIn("proxy-oidc-client-secret:", config)
        self.assertIn("proxy-jwt-secret:", config)
        self.assertIn("proxy-jwt-encryption-key:", config)
        self.assertIn("allowed-origins:", config)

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
    def _run_common(self, script: str, env_overrides: dict[str, str] | None = None) -> subprocess.CompletedProcess:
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
            check=True,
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
                proxy-jwt-secret) echo "" ;;
                proxy-jwt-encryption-key) echo "" ;;
                proxy-jwt-issuer) echo "" ;;
                proxy-jwt-audience) echo "concourse-ci" ;;
                proxy-jwt-ttl-seconds) echo "2592000" ;;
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


if __name__ == "__main__":
    unittest.main()
