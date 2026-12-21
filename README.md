# Launchpad API Proxy

[![Test](https://github.com/fourdollars/lp-api-proxy/actions/workflows/test.yaml/badge.svg)](https://github.com/fourdollars/lp-api-proxy/actions/workflows/test.yaml)
[![CharmHub](https://img.shields.io/badge/CharmHub-lp--api--proxy-blue)](https://charmhub.io/lp-api-proxy)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

`lp-api-proxy` is a lightweight OIDC Provider for clients such as Concourse CI.
It converts Launchpad OAuth 1.0a login into standard OAuth 2.0/OIDC tokens.
For Concourse CI setup details, see the
[Generic OAuth configuration guide](https://concourse-ci.org/docs/auth-and-teams/configuring/generic-oauth/).

## Quick start (local)

```bash
git clone --depth=1 https://github.com/fourdollars/lp-api-proxy.git
cd lp-api-proxy
uv sync --python 3.13
uv run gunicorn main:app -k uvicorn.workers.UvicornWorker -b 0.0.0.0:3456 -w 4
```

Then open:

- `http://localhost:3456/example.html`
- `http://localhost:3456/.well-known/openid-configuration`

## How it works

```mermaid
sequenceDiagram
    participant CI as Concourse CI
    participant Proxy as lp-api-proxy
    participant LP as Launchpad

    CI->>Proxy: 1. GET /oauth2/login (OIDC auth request)
    Proxy->>LP: 2. OAuth 1.0a request-token + authorize-token + access-token
    LP-->>Proxy: 3. User-scoped oauth_token + oauth_token_secret
    Proxy-->>CI: 4. OIDC code -> /oauth2/token -> id_token + access_token
    CI->>Proxy: 5. Authorization: Bearer <access_token>
    Proxy->>Proxy: 6. Verify JWT, decrypt embedded Launchpad credential
    Proxy->>LP: 7. Re-sign as OAuth 1.0a and call /devel/*
    LP-->>Proxy: 8. JSON response
    Proxy-->>CI: 9. JSON response
```

The proxy is stateless: it does not store user tokens in DB/Redis.
Per-user Launchpad credentials are encrypted inside `lp_cred` and carried in signed JWTs.

The OIDC `userinfo` response includes:

- `sub`
- `username`
- `user_id`
- `name`
- `email` and `email_verified` (when Launchpad exposes a confirmed email)
- `groups` (direct Launchpad team names, e.g. `my-group`)

## OIDC endpoints (for Concourse)

- `GET /.well-known/openid-configuration`
- `GET /oauth2/jwks`
- `GET /oauth2/login`
- `GET /oauth2/callback` (internal callback endpoint)
- `POST /oauth2/token`
- `GET /oauth2/userinfo`

## Launchpad passthrough endpoints

- `POST /+request-token`
- `GET /+authorize-token`
- `POST /+access-token`
- `GET|POST|PATCH|PUT /devel/{api}`

`/devel/{api}` accepts:
- `Authorization: OAuth ...` (raw Launchpad OAuth 1.0a)
- `Authorization: Bearer <access_token>` (issued by `/oauth2/token`)

## Required environment variables

| Variable | Description |
| --- | --- |
| `PROXY_JWT_SECRET` | HS256 signing secret for internal/session/access JWTs. |
| `PROXY_JWT_ENCRYPTION_KEY` | Fernet key for encrypting embedded Launchpad credentials. |
| `PROXY_ALLOWED_ORIGINS` | Comma-separated origins (`http(s)://host[:port]`) used for CORS allowlist and enforced `/oauth2/login` `redirect_uri` origin checks (for example `http://ci.internal:8080,https://ci.example.com`). Wildcards (`*`) and empty values are rejected on `/oauth2/login`. |

## Optional environment variables

| Variable | Description |
| --- | --- |
| `PROXY_BASE_URL` | Public base URL (default: `http://localhost:3456`). Its origin is included in CORS `allow_origins` (never falling back to `*` when `PROXY_BASE_URL` or `PROXY_ALLOWED_ORIGINS` is set), and `<PROXY_BASE_URL>/example.html` is permitted as a same-origin self-test page. |
| `PROXY_RSA_PRIVATE_KEY` | RSA private key PEM for RS256 `id_token` signing. |
| `PROXY_RSA_PRIVATE_KEY_B64` | Base64-encoded RSA private key PEM (written by the Juju charm from `proxy-rsa-private-key` or auto-generated and persisted; takes precedence over `PROXY_RSA_PRIVATE_KEY`). |
| `PROXY_OIDC_CLIENT_ID` | Optional single OAuth client_id (default: `""`). Combined as a union with `PROXY_OIDC_CLIENTS`. At least one client must be configured via `PROXY_OIDC_CLIENT_ID` or `PROXY_OIDC_CLIENTS`. |
| `PROXY_OIDC_CLIENT_SECRET` | `client_secret` for `PROXY_OIDC_CLIENT_ID`. |
| `PROXY_OIDC_CLIENTS` | JSON array (`[{"client_id": ..., "client_secret": ...}]`) or map (`{"id": "secret"}`) of additional confidential OIDC clients (combined as a union with `PROXY_OIDC_CLIENT_ID`). |
| `PROXY_OIDC_CLIENTS_B64` | Base64-encoded JSON array of additional OIDC clients (written by the Juju charm from `proxy-oidc-clients`; takes precedence over `PROXY_OIDC_CLIENTS`). |
| `LP_CONSUMER_KEY` | Launchpad OAuth 1.0a consumer key (default: `lp-api-proxy`). |
| `LP_CONSUMER_SECRET` | Launchpad consumer secret (typically empty for Launchpad). |
| `LP_SIGNATURE_METHOD` | `PLAINTEXT` (default) or `HMAC-SHA1`. |
| `LP_REQUEST_TIMEOUT_SECONDS` | Timeout in seconds for outbound Launchpad HTTP requests (default: `15`). |
| `PROXY_JWT_ISSUER` | Issuer claim override (default: `PROXY_BASE_URL`). |
| `PROXY_JWT_AUDIENCE` | Access-token audience (default: `lp-api-proxy`). |
| `PROXY_JWT_TTL_SECONDS` | Access-token lifetime (default: `2592000`). When using `refresh_token`, you may lower this (for example `3600`). |
| `PROXY_REFRESH_TTL_SECONDS` | Refresh-token lifetime (default: `2592000`). |
| `PROXY_CODE_TTL_SECONDS` | Authorization code lifetime (default: `120`). |
| `LOGIN_SESSION_TTL_SECONDS` | Login session token lifetime (default: `600`). |

## Local quick start example

```bash
export PROXY_BASE_URL='http://localhost:3456'
export PROXY_JWT_SECRET='replace-with-long-random-secret'
export PROXY_JWT_ENCRYPTION_KEY='replace-with-fernet-key'
export LP_CONSUMER_KEY='lp-api-proxy'
export PROXY_ALLOWED_ORIGINS='http://localhost:8080'
export PROXY_OIDC_CLIENT_ID='concourse-ci'

uv run --python 3.13 uvicorn main:app --host 0.0.0.0 --port 3456 --reload
```

## Deploy with Juju machine charm

Deploy from CharmHub edge channel:

```bash
juju deploy lp-api-proxy --channel edge
```

Or deploy this repository path directly:

```bash
juju deploy -m cci --base ubuntu@24.04 /path/to/lp-api-proxy lp-api-proxy --to 0
```

Recommended config for Concourse running on the same machine:

```bash
juju config -m cci lp-api-proxy \
  proxy-base-url=http://localhost:3456 \
  allowed-origins=http://localhost:8080 \
  proxy-oidc-client-id=myclientid \
  proxy-oidc-client-secret=myclientsecret
```

For public access from other hosts, set `proxy-base-url` to a reachable unit URL
(for example `http://<unit-ip>:3456`) instead of `localhost`.

### Multiple OIDC clients with Juju secrets (Juju 3.3+)

You can register additional confidential OIDC clients using a Juju secret. The
effective OIDC clients are the **union** of `(proxy-oidc-client-id,
proxy-oidc-client-secret)` and `proxy-oidc-clients`:

```bash
juju add-secret lp-oidc-clients \
  client-id-0="Concourse CI prod" client-secret-0="foo" \
  client-id-1="Concourse CI stag" client-secret-1="bar"
# Outputs e.g. secret:d1a2b3c4...

juju grant-secret lp-oidc-clients lp-api-proxy
juju config -m cci lp-api-proxy \
  allowed-origins=https://prod.example.com,https://stag.example.com \
  proxy-oidc-clients=secret:d1a2b3c4...
```

Updating the secret via `juju update-secret` triggers the `secret-changed` hook
and automatically reloads the service. Because `proxy-oidc-client-id` defaults
to `""`, only the clients defined in `proxy-oidc-clients` are active unless
`proxy-oidc-client-id` is also configured.

## Concourse group authorization

You can use Concourse team group mapping directly:

```bash
CONCOURSE_MAIN_TEAM_OAUTH_GROUP=my-group
```

Because `userinfo.groups` contains Launchpad team names, Concourse can match
`my-group` without additional claim transformation.

## Grafana Generic OAuth

`lp-api-proxy` works with Grafana's
[Generic OAuth](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/)
provider using the following settings:

```ini
[auth.generic_oauth]
enabled = true
name = Launchpad
client_id = <client-id>
client_secret = <client-secret>
scopes = openid profile email

auth_url = https://<proxy-base-url>/oauth2/login
token_url = https://<proxy-base-url>/oauth2/token
api_url = https://<proxy-base-url>/oauth2/userinfo

use_pkce = true
use_refresh_token = true
validate_id_token = true
jwk_set_url = https://<proxy-base-url>/oauth2/jwks

groups_attribute_path = groups
allowed_groups = my-team-a,my-team-b
role_attribute_path = contains(groups[*], 'my-admin-team') && 'Admin' || 'Viewer'
```

Notes:
- Keep `scopes = openid profile email`; `groups` is always included in tokens and `/oauth2/userinfo` without requesting a `groups` scope.
- `groups` contains bare Launchpad team names (without any `grp:` prefix).
- Refresh tokens are issued automatically for confidential clients (authenticated with `client_secret`) and re-fetch Launchpad profile/groups on refresh.
- Grafana requires an `email` claim for login/sign-up; users who hide their email in Launchpad will not have `email` populated (the proxy logs a warning).
- When `allow-permission` is `READ_PUBLIC`, Launchpad returns `401` (`launchpad.LimitedView`) for users in private teams, so the proxy falls back to public direct team memberships only.
