#!/usr/bin/env bash
set -euo pipefail

CHARM_DIR="${JUJU_CHARM_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
APP_DIR="${CHARM_DIR}"
VENV_DIR="/var/lib/lp-api-proxy/venv"
STATE_DIR="/var/lib/lp-api-proxy"
STATE_FILE="${STATE_DIR}/generated-secrets.env"
ENV_FILE="/etc/lp-api-proxy.env"
SERVICE_FILE="/etc/systemd/system/lp-api-proxy.service"

config() {
  config-get "$1"
}

trim_whitespace() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "${value}"
}

apply_proxy_env() {
  local juju_http_proxy juju_https_proxy juju_no_proxy
  juju_http_proxy="$(trim_whitespace "${JUJU_CHARM_HTTP_PROXY:-}")"
  juju_https_proxy="$(trim_whitespace "${JUJU_CHARM_HTTPS_PROXY:-}")"
  juju_no_proxy="$(trim_whitespace "${JUJU_CHARM_NO_PROXY:-}")"

  if [[ -n "${juju_http_proxy}" ]]; then
    export HTTP_PROXY="${juju_http_proxy}"
    export http_proxy="${juju_http_proxy}"
  fi
  if [[ -n "${juju_https_proxy}" ]]; then
    export HTTPS_PROXY="${juju_https_proxy}"
    export https_proxy="${juju_https_proxy}"
  fi
  if [[ -n "${juju_no_proxy}" ]]; then
    export NO_PROXY="${juju_no_proxy}"
    export no_proxy="${juju_no_proxy}"
  fi
}

effective_base_url() {
  local base_url listen_port private_addr
  base_url="$(config proxy-base-url)"
  listen_port="$(to_int_string "$(config listen-port)")"
  if [[ -z "${base_url}" ]]; then
    private_addr="$(unit-get private-address)"
    base_url="http://${private_addr}:${listen_port}"
  fi
  echo "${base_url}"
}

to_int_string() {
  python3 - "$1" <<'PY'
import sys
value = sys.argv[1].strip()
print(int(float(value)))
PY
}

ensure_state_dir() {
  mkdir -p "${STATE_DIR}"
  chmod 700 "${STATE_DIR}"
}

generate_defaults_if_missing() {
  ensure_state_dir
  if [[ ! -f "${STATE_FILE}" ]]; then
    cat >"${STATE_FILE}" <<'EOF'
PROXY_JWT_SECRET=
PROXY_JWT_ENCRYPTION_KEY=
PROXY_RSA_PRIVATE_KEY_B64=
EOF
    chmod 600 "${STATE_FILE}"
  fi

  # shellcheck disable=SC1090
  source "${STATE_FILE}"

  if [[ -z "${PROXY_JWT_SECRET:-}" ]]; then
    PROXY_JWT_SECRET="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(48))
PY
)"
  fi

  if [[ -z "${PROXY_JWT_ENCRYPTION_KEY:-}" ]]; then
    PROXY_JWT_ENCRYPTION_KEY="$(python3 - <<'PY'
import base64, os
print(base64.urlsafe_b64encode(os.urandom(32)).decode())
PY
)"
  fi

  if [[ -z "${PROXY_RSA_PRIVATE_KEY_B64:-}" ]]; then
    PROXY_RSA_PRIVATE_KEY_B64="$(openssl genrsa 2048 2>/dev/null | base64 | tr -d '\n')"
  fi

  cat >"${STATE_FILE}" <<EOF
PROXY_JWT_SECRET=${PROXY_JWT_SECRET}
PROXY_JWT_ENCRYPTION_KEY=${PROXY_JWT_ENCRYPTION_KEY}
PROXY_RSA_PRIVATE_KEY_B64=${PROXY_RSA_PRIVATE_KEY_B64}
EOF
  chmod 600 "${STATE_FILE}"
}

ensure_runtime() {
  apply_proxy_env
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv

  mkdir -p "${VENV_DIR}"
  if [[ ! -x "${VENV_DIR}/bin/python3" ]]; then
    python3 -m venv "${VENV_DIR}"
  fi

  if [[ -d "${APP_DIR}/vendor" ]]; then
    # Install from bundled wheels (no network access required)
    "${VENV_DIR}/bin/pip" install --no-index --find-links "${APP_DIR}/vendor" -r "${APP_DIR}/requirements.txt"
  else
    "${VENV_DIR}/bin/pip" install --upgrade pip >/dev/null
    "${VENV_DIR}/bin/pip" install -r "${APP_DIR}/requirements.txt"
  fi
}

write_env_file() {
  generate_defaults_if_missing
  # shellcheck disable=SC1090
  source "${STATE_FILE}"

  local listen_host listen_port base_url
  listen_host="$(config listen-host)"
  listen_port="$(to_int_string "$(config listen-port)")"
  base_url="$(effective_base_url)"

  local client_id client_secret oidc_clients_secret oidc_clients_b64
  local jwt_secret jwt_key rsa_private_key rsa_private_key_b64 jwt_issuer jwt_aud jwt_ttl refresh_ttl code_ttl session_ttl allowed_origins allow_permission
  local http_proxy https_proxy no_proxy
  client_id="$(config proxy-oidc-client-id)"
  client_secret="$(config proxy-oidc-client-secret)"
  oidc_clients_secret="$(config proxy-oidc-clients)"
  oidc_clients_b64=""
  if [[ -n "${oidc_clients_secret}" ]]; then
    local secret_json
    if ! secret_json="$(secret-get --refresh --format=json "${oidc_clients_secret}")"; then
      echo "ERROR: Failed to read Juju secret '${oidc_clients_secret}'. Ensure 'juju grant-secret <secret> <app>' was run." >&2
      return 1
    fi
    if ! oidc_clients_b64="$(resolve_oidc_clients_b64 "${secret_json}")"; then
      status-set blocked "Invalid proxy-oidc-clients secret format" || true
      return 1
    fi
  fi
  jwt_secret="$(config proxy-jwt-secret)"
  jwt_key="$(config proxy-jwt-encryption-key)"
  rsa_private_key="$(config proxy-rsa-private-key)"
  jwt_issuer="$(config proxy-jwt-issuer)"
  jwt_aud="$(config proxy-jwt-audience)"
  jwt_ttl="$(to_int_string "$(config proxy-jwt-ttl-seconds)")"
  refresh_ttl="$(to_int_string "$(config proxy-refresh-ttl-seconds)")"
  code_ttl="$(to_int_string "$(config proxy-code-ttl-seconds)")"
  session_ttl="$(to_int_string "$(config login-session-ttl-seconds)")"
  allowed_origins="$(config allowed-origins)"
  allow_permission="$(config allow-permission)"
  http_proxy="$(trim_whitespace "${JUJU_CHARM_HTTP_PROXY:-}")"
  https_proxy="$(trim_whitespace "${JUJU_CHARM_HTTPS_PROXY:-}")"
  no_proxy="$(trim_whitespace "${JUJU_CHARM_NO_PROXY:-}")"

  if [[ -z "${jwt_secret}" ]]; then
    jwt_secret="${PROXY_JWT_SECRET}"
  fi
  if [[ -z "${jwt_key}" ]]; then
    jwt_key="${PROXY_JWT_ENCRYPTION_KEY}"
  fi
  if [[ -n "$(trim_whitespace "${rsa_private_key}")" ]]; then
    rsa_private_key_b64="$(printf '%s' "${rsa_private_key}" | base64 | tr -d '\n')"
  else
    rsa_private_key_b64="${PROXY_RSA_PRIVATE_KEY_B64}"
  fi

  cat >"${ENV_FILE}" <<EOF
PROXY_BASE_URL=${base_url}
PROXY_OIDC_CLIENT_ID=${client_id}
PROXY_OIDC_CLIENT_SECRET=${client_secret}
PROXY_JWT_SECRET=${jwt_secret}
PROXY_JWT_ENCRYPTION_KEY=${jwt_key}
PROXY_RSA_PRIVATE_KEY_B64=${rsa_private_key_b64}
PROXY_JWT_ISSUER=${jwt_issuer}
PROXY_JWT_AUDIENCE=${jwt_aud}
PROXY_JWT_TTL_SECONDS=${jwt_ttl}
PROXY_REFRESH_TTL_SECONDS=${refresh_ttl}
PROXY_CODE_TTL_SECONDS=${code_ttl}
LOGIN_SESSION_TTL_SECONDS=${session_ttl}
PROXY_ALLOWED_ORIGINS=${allowed_origins}
LP_ALLOW_PERMISSION=${allow_permission}
LP_CONSUMER_KEY=lp-api-proxy
LP_CONSUMER_SECRET=
LP_SIGNATURE_METHOD=PLAINTEXT
EOF
  if [[ -n "${oidc_clients_b64}" ]]; then
    cat >>"${ENV_FILE}" <<EOF
PROXY_OIDC_CLIENTS_B64=${oidc_clients_b64}
EOF
  fi
  if [[ -n "${http_proxy}" ]]; then
    cat >>"${ENV_FILE}" <<EOF
HTTP_PROXY=${http_proxy}
http_proxy=${http_proxy}
EOF
  fi
  if [[ -n "${https_proxy}" ]]; then
    cat >>"${ENV_FILE}" <<EOF
HTTPS_PROXY=${https_proxy}
https_proxy=${https_proxy}
EOF
  fi
  if [[ -n "${no_proxy}" ]]; then
    cat >>"${ENV_FILE}" <<EOF
NO_PROXY=${no_proxy}
no_proxy=${no_proxy}
EOF
  fi
  chmod 600 "${ENV_FILE}"
}

resolve_oidc_clients_b64() {
  python3 - "$1" <<'PY'
import base64
import json
import re
import sys

raw = sys.argv[1]
try:
    data = json.loads(raw)
except json.JSONDecodeError as exc:
    print(f"ERROR: secret-get did not return valid JSON: {exc}", file=sys.stderr)
    sys.exit(1)

if not isinstance(data, dict):
    print("ERROR: Juju secret content must be a key-value mapping", file=sys.stderr)
    sys.exit(1)

pattern = re.compile(r"^client-(id|secret)-(\d+)$")
slots = {}
for key, value in data.items():
    match = pattern.match(str(key))
    if not match:
        print(
            f"ERROR: unsupported secret key {key!r}; expected client-id-<N> and client-secret-<N>",
            file=sys.stderr,
        )
        sys.exit(1)
    kind, idx_str = match.group(1), match.group(2)
    idx = int(idx_str)
    slots.setdefault(idx, {})[kind] = "" if value is None else str(value)

entries = []
seen_ids = set()
for idx in sorted(slots):
    slot = slots[idx]
    cid = slot.get("id", "")
    csec = slot.get("secret", "")
    if not cid.strip() and not csec:
        continue
    if not cid.strip() or not csec:
        print(
            f"ERROR: client-id-{idx} and client-secret-{idx} must both be non-empty",
            file=sys.stderr,
        )
        sys.exit(1)
    if cid in seen_ids:
        print(
            f"ERROR: duplicate client_id {cid!r} in proxy-oidc-clients secret",
            file=sys.stderr,
        )
        sys.exit(1)
    seen_ids.add(cid)
    entries.append({"client_id": cid, "client_secret": csec})

if not entries:
    print(
        "ERROR: proxy-oidc-clients secret must define at least one client-id-<N>/client-secret-<N> pair",
        file=sys.stderr,
    )
    sys.exit(1)

compact = json.dumps(entries, ensure_ascii=True, separators=(",", ":"))
print(base64.b64encode(compact.encode("utf-8")).decode("ascii"))
PY
}

validate_charm_config() {
  local allowed_origins client_id oidc_clients_secret
  allowed_origins="$(config allowed-origins)"
  client_id="$(config proxy-oidc-client-id)"
  oidc_clients_secret="$(config proxy-oidc-clients)"
  python3 - "${allowed_origins}" "${client_id}" "${oidc_clients_secret}" <<'PY'
import sys
import urllib.parse

allowed_origins_raw, client_id_raw, oidc_clients_secret = sys.argv[1:4]

origins = []
for item in allowed_origins_raw.split(","):
    text = item.strip()
    if not text:
        continue
    if text == "*":
        print("ERROR: wildcard '*' is not permitted in allowed-origins", file=sys.stderr)
        sys.exit(1)
    parsed = urllib.parse.urlsplit(text)
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        print(
            f"ERROR: invalid allowed-origins entry {text!r}: expected http(s)://host[:port]",
            file=sys.stderr,
        )
        sys.exit(1)
    origins.append(f"{parsed.scheme.lower()}://{parsed.netloc.lower()}")

if not origins:
    print("ERROR: allowed-origins must be configured", file=sys.stderr)
    sys.exit(1)

if not client_id_raw.strip() and not oidc_clients_secret.strip():
    print(
        "ERROR: at least one OIDC client must be configured via proxy-oidc-client-id or proxy-oidc-clients",
        file=sys.stderr,
    )
    sys.exit(1)
PY
}

apply_and_restart_or_block() {
  write_env_file
  local validation_msg
  if ! validation_msg="$(validate_charm_config 2>&1)"; then
    echo "${validation_msg}" >&2
    stop_service
    status-set blocked "${validation_msg#ERROR: }"
    return 0
  fi
  write_service_file
  reload_and_restart_service
  status-set active "lp-api-proxy ready at $(effective_base_url)"
}

write_service_file() {
  local listen_host listen_port
  listen_host="$(config listen-host)"
  listen_port="$(to_int_string "$(config listen-port)")"

  cat >"${SERVICE_FILE}" <<EOF
[Unit]
Description=lp-api-proxy service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${VENV_DIR}/bin/uvicorn main:app --host ${listen_host} --port ${listen_port}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
}

reload_and_restart_service() {
  local listen_port
  listen_port="$(to_int_string "$(config listen-port)")"
  systemctl daemon-reload
  systemctl enable lp-api-proxy.service
  systemctl restart lp-api-proxy.service
  open-port "${listen_port}/tcp"
}

stop_service() {
  local listen_port
  listen_port="$(to_int_string "$(config listen-port)")"
  systemctl stop lp-api-proxy.service || true
  systemctl disable lp-api-proxy.service || true
  close-port "${listen_port}/tcp" || true
}
