from fastapi import FastAPI, HTTPException, Form, Header, Request, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
    RedirectResponse,
    JSONResponse,
)
from starlette.exceptions import HTTPException as StarletteHTTPException

# from starlette.middleware.base import BaseHTTPMiddleware
from dataclasses import dataclass
from typing import Annotated, Optional, Union
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.parse
import warnings
import re

import jwt
import requests
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa_gen
from cryptography.hazmat.primitives.serialization import load_pem_private_key

logger = logging.getLogger(__name__)

LAUNCHPAD_URL = "https://launchpad.net"
LAUNCHPAD_API = "https://api.launchpad.net"
LP_REQUEST_TIMEOUT_SECONDS = float(os.environ.get("LP_REQUEST_TIMEOUT_SECONDS", "15"))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


# --- Launchpad OAuth 1.0a signing (used by the token exchange adapter) ----
#
# The proxy itself acts as an OAuth 1.0a *consumer* towards Launchpad, so it
# can drive the three-legged handshake (request-token -> user authorization
# -> access-token) on behalf of clients that only speak OAuth 2.0 / OIDC
# (e.g. Concourse CI). Launchpad doesn't hand out consumer secrets, so the
# signature is normally PLAINTEXT with an empty consumer secret, exactly
# like launchpadlib.
#
#   LP_CONSUMER_KEY       Consumer key the proxy identifies itself with to
#                          Launchpad (default: "lp-api-proxy").
#   LP_CONSUMER_SECRET    Consumer secret, usually blank for Launchpad.
#   LP_SIGNATURE_METHOD   "PLAINTEXT" (default) or "HMAC-SHA1".

LP_CONSUMER_KEY = os.environ.get("LP_CONSUMER_KEY", "lp-api-proxy")
LP_CONSUMER_SECRET = os.environ.get("LP_CONSUMER_SECRET", "")
LP_SIGNATURE_METHOD = os.environ.get("LP_SIGNATURE_METHOD", "PLAINTEXT")
LP_ALLOW_PERMISSION = [
    item.strip()
    for item in os.environ.get("LP_ALLOW_PERMISSION", "").split(",")
    if item.strip()
]
def _validate_allowed_origin(origin_text):
    raw = (origin_text or "").strip()
    if not raw or raw == "*":
        raise ValueError(
            f"Invalid PROXY_ALLOWED_ORIGINS entry {origin_text!r}: expected http(s)://host[:port]"
        )
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError as exc:
        raise ValueError(
            f"Invalid PROXY_ALLOWED_ORIGINS entry {origin_text!r}: {exc}"
        ) from exc
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"Invalid PROXY_ALLOWED_ORIGINS entry {origin_text!r}: expected http(s)://host[:port]"
        )
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _parse_allowed_origins(raw_value):
    origins_list = []
    for item in (raw_value or "").split(","):
        if not item.strip():
            continue
        normalized = _validate_allowed_origin(item)
        if normalized not in origins_list:
            origins_list.append(normalized)
    return origins_list


PROXY_ALLOWED_ORIGINS = _parse_allowed_origins(
    os.environ.get("PROXY_ALLOWED_ORIGINS", "")
)
MAX_CONSUMER_KEY_LENGTH = 255


def _percent_encode(value):
    return urllib.parse.quote(str(value), safe="~")


def _origin_from_redirect_uri(redirect_uri):
    if not redirect_uri:
        return None
    try:
        parsed = urllib.parse.urlsplit(redirect_uri)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _is_example_html_redirect_uri(redirect_uri, request: Request = None):
    if not redirect_uri:
        return False
    base = effective_base_url(request)
    if not base:
        return False
    try:
        parsed = urllib.parse.urlsplit(redirect_uri)
        base_parsed = urllib.parse.urlsplit(base)
    except ValueError:
        return False
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        return False
    expected_path = f"{base_parsed.path.rstrip('/')}/example.html"
    return (
        parsed.scheme.lower() == base_parsed.scheme.lower()
        and parsed.netloc.lower() == base_parsed.netloc.lower()
        and parsed.path == expected_path
    )


def _normalize_consumer_key(value):
    text = (value or "").replace("\r", " ").replace("\n", " ").strip()
    text = re.sub(r"\s+", " ", text)
    # Keep a conservative ASCII subset to avoid Launchpad-side parsing issues.
    text = re.sub(r"[^A-Za-z0-9 ._:/()\-]", "", text)
    return text[:MAX_CONSUMER_KEY_LENGTH] if text else LP_CONSUMER_KEY


def _dynamic_consumer_key(client_id, redirect_uri):
    origin = _origin_from_redirect_uri(redirect_uri)
    if not origin:
        return LP_CONSUMER_KEY

    base = (client_id or "").strip() or LP_CONSUMER_KEY
    return _normalize_consumer_key(f"{base} ({origin})")


def _require_allowed_origin(redirect_uri, request: Request = None):
    if not PROXY_ALLOWED_ORIGINS:
        raise HTTPException(
            status_code=500,
            detail="PROXY_ALLOWED_ORIGINS is required",
        )
    origin = _origin_from_redirect_uri(redirect_uri)
    if not origin:
        raise HTTPException(
            status_code=400,
            detail="redirect_uri with an absolute origin is required",
        )
    if _is_example_html_redirect_uri(redirect_uri, request):
        return origin
    if origin.lower().rstrip("/") not in PROXY_ALLOWED_ORIGINS:
        raise HTTPException(
            status_code=403,
            detail="redirect_uri origin is not allowed by PROXY_ALLOWED_ORIGINS",
        )
    return origin


def _oauth1_hmac_sha1_signature(
    http_method, url, params, consumer_secret, token_secret
):
    parsed = urllib.parse.urlsplit(url)
    base_url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, "", "")
    )
    normalized = "&".join(
        f"{_percent_encode(k)}={_percent_encode(v)}"
        for k, v in sorted(params.items())
        if k != "oauth_signature"
    )
    base_string = "&".join(
        [http_method.upper(), _percent_encode(base_url), _percent_encode(normalized)]
    )
    key = (
        _percent_encode(consumer_secret or "")
        + "&"
        + _percent_encode(token_secret or "")
    ).encode()
    digest = hmac.new(key, base_string.encode(), hashlib.sha1).digest()
    return base64.b64encode(digest).decode()


def _oauth1_params(
    consumer_key,
    consumer_secret,
    token=None,
    token_secret=None,
    signature_method=LP_SIGNATURE_METHOD,
    http_method="GET",
    url=None,
    callback=None,
):
    """Return a dict of OAuth 1.0a parameters (including signature).
    Launchpad accepts these as form-body fields for its token endpoints,
    and as an Authorization header for regular API calls."""
    params = {
        "oauth_consumer_key": consumer_key,
        "oauth_signature_method": signature_method,
        "oauth_timestamp": str(int(time.time())),
        "oauth_nonce": secrets.token_hex(16),
        "oauth_version": "1.0",
    }
    if token:
        params["oauth_token"] = token
    if callback:
        params["oauth_callback"] = callback

    if signature_method == "PLAINTEXT":
        signature = (
            _percent_encode(consumer_secret or "")
            + "&"
            + _percent_encode(token_secret or "")
        )
    elif signature_method == "HMAC-SHA1":
        if not url:
            raise HTTPException(
                status_code=500, detail="HMAC-SHA1 signing requires a URL."
            )
        signature = _oauth1_hmac_sha1_signature(
            http_method, url, params, consumer_secret, token_secret
        )
    else:
        raise HTTPException(
            status_code=500,
            detail=f"Unsupported OAuth1 signature method: {signature_method}",
        )
    params["oauth_signature"] = signature
    return params


def _oauth1_authorization_header(
    consumer_key,
    consumer_secret,
    token=None,
    token_secret=None,
    signature_method=LP_SIGNATURE_METHOD,
    http_method="GET",
    url=None,
    callback=None,
):
    """Build a fresh OAuth 1.0a Authorization header (for regular API calls)."""
    params = _oauth1_params(
        consumer_key, consumer_secret, token, token_secret,
        signature_method, http_method, url, callback,
    )
    return "OAuth " + ", ".join(
        f'{k}="{_percent_encode(v)}"' for k, v in params.items()
    )


# --- Built-in OIDC Provider (Launchpad OAuth 1.0a backend) ---------------
#
# lp-api-proxy acts as a standards-compliant OIDC Provider for clients
# such as Concourse CI. Launchpad's OAuth 1.0a three-legged flow is the
# actual authentication mechanism; the proxy translates the result into
# standard OIDC tokens that Concourse can consume without ever knowing
# about OAuth 1.0a.
#
# Flow:
#  1. Concourse redirects user to /oauth2/login (authorization_endpoint).
#  2. Proxy drives the Launchpad OAuth 1.0a handshake (proxy = consumer).
#  3. After user approves on Launchpad, proxy fetches the user profile from
#     api.launchpad.net, issues a short-lived encrypted authorization "code"
#     containing LP credentials + user info, and redirects to redirect_uri?code=...
#  4. Concourse calls POST /oauth2/token and receives:
#       - id_token  (RS256 JWT) — Concourse verifies via /oauth2/jwks
#       - access_token (HS256 JWT) — carries encrypted LP credentials for /devel/*
#  5. Proxy stays 100%% stateless: all state travels encrypted in tokens.
#
# Required:
#   PROXY_JWT_SECRET          HMAC secret (≥32 bytes) for HS256 tokens.
#   PROXY_JWT_ENCRYPTION_KEY  Fernet key for encrypting LP credentials in JWTs.
#
# Optional:
#   PROXY_BASE_URL            Public base URL (default: http://localhost:3456).
#   PROXY_ALLOWED_ORIGINS     Required comma-separated redirect_uri origins allowed for:
#                              1) CORS allow_origins
#                              2) dynamic Launchpad oauth_consumer_key naming
#   PROXY_RSA_PRIVATE_KEY     PEM RSA private key for RS256 id_tokens.
#                              Generate: openssl genrsa 2048
#                              Omitting generates an ephemeral key (not for production).
#   PROXY_OIDC_CLIENT_ID      Optional single client_id (default: "").
#   PROXY_OIDC_CLIENT_SECRET  client_secret for PROXY_OIDC_CLIENT_ID.
#   PROXY_OIDC_CLIENTS        JSON list/map of additional confidential OIDC clients
#                              (combined as union with PROXY_OIDC_CLIENT_ID).
#   PROXY_OIDC_CLIENTS_B64    Base64-encoded JSON list of additional OIDC clients
#                              (takes precedence over PROXY_OIDC_CLIENTS).
#   PROXY_JWT_ISSUER          iss claim override (default: PROXY_BASE_URL).
#   PROXY_JWT_AUDIENCE        aud claim for access tokens (default: "lp-api-proxy").
#   PROXY_JWT_TTL_SECONDS     Access token lifetime (default: 2592000 = 30 days).
#   PROXY_CODE_TTL_SECONDS    Authorization code lifetime (default: 120 seconds).
#   LOGIN_SESSION_TTL_SECONDS Login session token lifetime (default: 600 seconds).

PROXY_BASE_URL = os.environ.get("PROXY_BASE_URL", "").rstrip("/")


def effective_base_url(request: Request = None) -> str:
    """Return PROXY_BASE_URL if configured, otherwise derive from the request."""
    if PROXY_BASE_URL:
        return PROXY_BASE_URL
    if request is not None:
        return str(request.base_url).rstrip("/")
    return "http://localhost:3456"


@dataclass(frozen=True)
class OidcClientConfig:
    client_id: str
    client_secret: Optional[str]
    is_legacy_default: bool = False


def _load_oidc_clients() -> dict[str, OidcClientConfig]:
    clients: dict[str, OidcClientConfig] = {}

    legacy_id = (os.environ.get("PROXY_OIDC_CLIENT_ID", "") or "").strip()
    legacy_secret = os.environ.get("PROXY_OIDC_CLIENT_SECRET") or None
    if legacy_id:
        clients[legacy_id] = OidcClientConfig(
            client_id=legacy_id,
            client_secret=legacy_secret,
            is_legacy_default=True,
        )

    raw_b64 = (os.environ.get("PROXY_OIDC_CLIENTS_B64", "") or "").strip()
    if raw_b64:
        try:
            raw_json = base64.b64decode(raw_b64.encode("ascii"), validate=True).decode(
                "utf-8"
            )
        except Exception as exc:
            raise ValueError(f"Invalid PROXY_OIDC_CLIENTS_B64: {exc}") from exc
    else:
        raw_json = (os.environ.get("PROXY_OIDC_CLIENTS", "") or "").strip()

    if raw_json:
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid PROXY_OIDC_CLIENTS JSON: {exc}") from exc

        if isinstance(parsed, dict):
            entries = [
                {"client_id": cid, "client_secret": secret}
                for cid, secret in parsed.items()
            ]
        elif isinstance(parsed, list):
            entries = parsed
        else:
            raise ValueError(
                "PROXY_OIDC_CLIENTS must be a JSON array or {client_id: client_secret} object"
            )

        seen_multi_ids: set[str] = set()
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise ValueError(
                    f"PROXY_OIDC_CLIENTS[{idx}] must be an object with client_id and client_secret"
                )
            unknown_keys = set(entry.keys()) - {"client_id", "client_secret"}
            if unknown_keys:
                raise ValueError(
                    f"PROXY_OIDC_CLIENTS[{idx}] contains unsupported keys: {sorted(unknown_keys)}"
                )
            cid = entry.get("client_id")
            csecret = entry.get("client_secret")
            if not isinstance(cid, str) or not cid.strip():
                raise ValueError(
                    f"PROXY_OIDC_CLIENTS[{idx}].client_id must be a non-empty string"
                )
            if not isinstance(csecret, str) or not csecret:
                raise ValueError(
                    f"PROXY_OIDC_CLIENTS[{idx}] ({cid!r}) must define a non-empty client_secret"
                )
            if cid in seen_multi_ids:
                raise ValueError(
                    f"Duplicate client_id {cid!r} in PROXY_OIDC_CLIENTS"
                )
            seen_multi_ids.add(cid)
            if cid in clients:
                logger.warning(
                    "OIDC client %r from PROXY_OIDC_CLIENTS overrides PROXY_OIDC_CLIENT_ID",
                    cid,
                )
            clients[cid] = OidcClientConfig(
                client_id=cid,
                client_secret=csecret,
                is_legacy_default=False,
            )

    return clients


def _compute_cors_origins() -> list[str]:
    base_origin = _origin_from_redirect_uri(PROXY_BASE_URL) if PROXY_BASE_URL else None
    if PROXY_ALLOWED_ORIGINS or base_origin:
        combined = list(PROXY_ALLOWED_ORIGINS)
        if base_origin and base_origin not in combined:
            combined.append(base_origin)
        return combined
    return ["*"]


def _load_rsa_private_key_pem() -> Optional[str]:
    raw_b64 = (os.environ.get("PROXY_RSA_PRIVATE_KEY_B64", "") or "").strip()
    if raw_b64:
        try:
            return base64.b64decode(raw_b64.encode("ascii"), validate=True).decode(
                "utf-8"
            )
        except Exception as exc:
            raise ValueError(f"Invalid PROXY_RSA_PRIVATE_KEY_B64: {exc}") from exc
    return os.environ.get("PROXY_RSA_PRIVATE_KEY")


PROXY_RSA_PRIVATE_KEY_PEM = _load_rsa_private_key_pem()
PROXY_OIDC_CLIENT_ID = (os.environ.get("PROXY_OIDC_CLIENT_ID", "") or "").strip()
PROXY_OIDC_CLIENT_SECRET = os.environ.get("PROXY_OIDC_CLIENT_SECRET") or None
OIDC_CLIENTS = _load_oidc_clients()
PROXY_JWT_SECRET = os.environ.get("PROXY_JWT_SECRET")
PROXY_JWT_ENCRYPTION_KEY = os.environ.get("PROXY_JWT_ENCRYPTION_KEY")
PROXY_JWT_ISSUER = os.environ.get("PROXY_JWT_ISSUER") or PROXY_BASE_URL
PROXY_JWT_AUDIENCE = os.environ.get("PROXY_JWT_AUDIENCE", "lp-api-proxy")
PROXY_JWT_TTL_SECONDS = int(os.environ.get("PROXY_JWT_TTL_SECONDS", "2592000"))
PROXY_REFRESH_TTL_SECONDS = int(os.environ.get("PROXY_REFRESH_TTL_SECONDS", "2592000"))
PROXY_CODE_TTL_SECONDS = int(os.environ.get("PROXY_CODE_TTL_SECONDS", "120"))
LOGIN_SESSION_TTL_SECONDS = int(os.environ.get("LOGIN_SESSION_TTL_SECONDS", "600"))

# RSA key management

_rsa_private_key = None
_rsa_key_id = None


def _jwk_thumbprint(pub_numbers) -> str:
    canonical = json.dumps(
        {
            "e": _int_to_base64url(pub_numbers.e),
            "kty": "RSA",
            "n": _int_to_base64url(pub_numbers.n),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return (
        base64.urlsafe_b64encode(hashlib.sha256(canonical).digest())
        .rstrip(b"=")
        .decode("ascii")
    )


def _get_rsa_private_key():
    global _rsa_private_key, _rsa_key_id
    if _rsa_private_key is None:
        if PROXY_RSA_PRIVATE_KEY_PEM:
            _rsa_private_key = load_pem_private_key(
                PROXY_RSA_PRIVATE_KEY_PEM.encode(), password=None
            )
        else:
            warnings.warn(
                "PROXY_RSA_PRIVATE_KEY is not set — generating an ephemeral RSA key. "
                "Concourse will reject id_tokens after a proxy restart. "
                "Run: openssl genrsa 2048 and set PROXY_RSA_PRIVATE_KEY."
            )
            _rsa_private_key = _rsa_gen.generate_private_key(
                public_exponent=65537, key_size=2048
            )
        _rsa_key_id = _jwk_thumbprint(_rsa_private_key.public_key().public_numbers())
    return _rsa_private_key, _rsa_key_id


def _int_to_base64url(n):
    length = (n.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()


def _jwks_document():
    priv, kid = _get_rsa_private_key()
    pub = priv.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": _int_to_base64url(pub.n),
                "e": _int_to_base64url(pub.e),
            }
        ]
    }


def _sign_id_token(payload):
    priv, kid = _get_rsa_private_key()
    return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})


# HS256 helpers (internal sessions + access tokens)


def _require_jwt_secret():
    if not PROXY_JWT_SECRET:
        raise HTTPException(
            status_code=500,
            detail="Token exchange is not configured: PROXY_JWT_SECRET is required.",
        )
    return PROXY_JWT_SECRET


def _fernet():
    if not PROXY_JWT_ENCRYPTION_KEY:
        raise HTTPException(
            status_code=500,
            detail="Token exchange is not configured: PROXY_JWT_ENCRYPTION_KEY is required.",
        )
    try:
        return Fernet(PROXY_JWT_ENCRYPTION_KEY.encode())
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Invalid PROXY_JWT_ENCRYPTION_KEY: {exc}"
        )


def _sign_jwt(payload, ttl_seconds):
    now = int(time.time())
    claims = {**payload, "iss": PROXY_JWT_ISSUER, "iat": now, "exp": now + ttl_seconds}
    return jwt.encode(claims, _require_jwt_secret(), algorithm="HS256")


def _verify_jwt(token, audience=None):
    try:
        return jwt.decode(
            token,
            _require_jwt_secret(),
            algorithms=["HS256"],
            audience=audience,
            options={"verify_aud": audience is not None},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid or expired token: {exc}")


# Launchpad user info


def _group_name_from_link(value):
    if not value or not isinstance(value, str):
        return None
    raw = value.strip().rstrip("/")
    if "/~" in raw:
        return raw.rsplit("/~", 1)[1].split("/", 1)[0]
    if raw.startswith("~"):
        return raw[1:].split("/", 1)[0]
    return None


def _extract_groups_from_membership_entry(entry):
    names = set()
    if not isinstance(entry, dict):
        return names

    for key in ("web_link", "self_link", "team_link"):
        value = entry.get(key)
        if isinstance(value, str):
            name = _group_name_from_link(value)
            if name:
                names.add(name)

    team = entry.get("team")
    if isinstance(team, dict):
        team_name = team.get("name")
        if team_name:
            names.add(str(team_name))
        for key in ("web_link", "self_link"):
            value = team.get(key)
            if isinstance(value, str):
                name = _group_name_from_link(value)
                if name:
                    names.add(name)

    name = entry.get("name")
    if isinstance(name, str) and name and " " not in name:
        names.add(name)

    return names


def _lp_fetch_groups(oauth_authorization_header, me_data):
    # Only direct memberships (memberships_details_collection_link) are used.
    # super_teams/team_memberships would additionally pull in indirect,
    # ancestor-team relationships that don't represent teams the user
    # actually joined.
    #
    # Launchpad returns HTTP 401 (launchpad.LimitedView) on authenticated
    # memberships_details requests when the user belongs to any private team
    # (e.g. ~canonical) and the OAuth token only has READ_PUBLIC scope. When
    # that happens, fall back to an unauthenticated request so public direct
    # memberships are still returned.
    link = me_data.get("memberships_details_collection_link")

    group_names = set()
    visited = set()
    headers = (
        {"Authorization": oauth_authorization_header}
        if oauth_authorization_header
        else {}
    )
    while isinstance(link, str) and link and link not in visited:
        visited.add(link)
        try:
            resp = requests.get(
                link,
                headers=headers,
                timeout=LP_REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            logger.warning("Failed to fetch Launchpad groups from %s: %s", link, exc)
            break
        if resp.status_code in (401, 403) and headers:
            logger.warning(
                "Authenticated Launchpad groups request failed for %s: HTTP %s; "
                "falling back to anonymous public memberships",
                link,
                resp.status_code,
            )
            headers = {}
            try:
                resp = requests.get(
                    link,
                    headers=headers,
                    timeout=LP_REQUEST_TIMEOUT_SECONDS,
                )
            except requests.RequestException as exc:
                logger.warning(
                    "Failed to fetch anonymous Launchpad groups from %s: %s",
                    link,
                    exc,
                )
                break
        if resp.status_code != requests.codes.ok:
            logger.warning(
                "Launchpad groups request failed for %s: HTTP %s",
                link,
                resp.status_code,
            )
            break
        payload = resp.json()
        for entry in payload.get("entries", []):
            group_names.update(_extract_groups_from_membership_entry(entry))
        link = payload.get("next_collection_link")

    return sorted(group_names)


class LaunchpadAuthError(HTTPException):
    """Raised when Launchpad rejects the stored OAuth 1.0a credential (401/403)."""


def _lp_fetch_me(oauth_token, oauth_token_secret, oauth_consumer_key):
    auth = _oauth1_authorization_header(
        oauth_consumer_key,
        LP_CONSUMER_SECRET,
        token=oauth_token,
        token_secret=oauth_token_secret,
        signature_method=LP_SIGNATURE_METHOD,
    )
    me_url = f"{LAUNCHPAD_API}/devel/people/+me"
    try:
        resp = requests.get(
            me_url,
            headers={"Authorization": auth},
            timeout=LP_REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        logger.error("Failed to fetch Launchpad user info from %s: %s", me_url, exc)
        raise HTTPException(
            status_code=502,
            detail=f"Failed to fetch Launchpad user info: {exc}",
        )
    if resp.status_code != requests.codes.ok:
        logger.error(
            "Failed to fetch Launchpad user info from %s: HTTP %s",
            me_url,
            resp.status_code,
        )
        if resp.status_code in (401, 403):
            raise LaunchpadAuthError(
                status_code=502,
                detail=f"Failed to fetch Launchpad user info: {resp.text}",
            )
        raise HTTPException(
            status_code=502,
            detail=f"Failed to fetch Launchpad user info: {resp.text}",
        )
    data = resp.json()
    groups = _lp_fetch_groups(auth, data)
    username = data.get("name", oauth_token)
    email = _lp_extract_preferred_email(data)
    user = {
        "sub": username,
        "username": username,
        "user_id": username,
        "name": data.get("display_name", data.get("name", "")),
        "groups": groups,
    }
    if email:
        user["email"] = email
        user["email_verified"] = True
    else:
        logger.warning(
            "Launchpad user %s has no exposed preferred email; "
            "OIDC clients requiring email (e.g. Grafana) may reject login",
            username,
        )
    return user


def _lp_extract_preferred_email(me_data):
    """Best-effort extraction of the user's preferred email address.

    Launchpad's people/+me resource exposes ``preferred_email_address_link``,
    a URL of the form ``.../~user/+email/<address>``. The email address is
    URL-encoded as the final path segment, so we can read it directly without
    an extra authenticated round-trip to Launchpad. Returns None when the
    field is absent (e.g. hide_email_addresses is set, or the OAuth scope
    doesn't grant access to it).
    """
    link = me_data.get("preferred_email_address_link")
    if not isinstance(link, str) or "+email/" not in link:
        return None
    candidate = link.rsplit("+email/", 1)[-1]
    candidate = urllib.parse.unquote(candidate)
    # Basic sanity check — don't propagate garbage as an email claim.
    if "@" not in candidate or " " in candidate:
        return None
    return candidate


# Authorization header resolver (Bearer JWT -> OAuth 1.0a)


def _resolve_authorization_header(authorization):
    """Pass-through for raw OAuth 1.0a headers; translate Bearer JWT issued
    by /oauth2/token into a fresh OAuth 1.0a signed header."""
    if not authorization or not authorization.startswith("Bearer "):
        return authorization

    token = authorization[len("Bearer "):]
    if not PROXY_JWT_SECRET or token.count(".") != 2:
        return authorization

    claims = _verify_jwt(token, audience=PROXY_JWT_AUDIENCE)
    if claims.get("typ") != "lp-access" or "lp_cred" not in claims:
        raise HTTPException(status_code=401, detail="Not a valid Launchpad access token")

    cred = json.loads(_fernet().decrypt(claims["lp_cred"].encode()).decode())
    return _oauth1_authorization_header(
        cred.get("oauth_consumer_key", LP_CONSUMER_KEY),
        LP_CONSUMER_SECRET,
        token=cred["oauth_token"],
        token_secret=cred["oauth_token_secret"],
        signature_method=LP_SIGNATURE_METHOD,
    )


app = FastAPI(
    title="Launchpad API Proxy",
    description="https://github.com/fourdollars/lp-api-proxy/",
    version="0.0.0",
    redoc_url="/",
    docs_url="/docs",
    openapi_url="/openapi.json",
    # root_path='/lp-api',
)

origins = _compute_cors_origins()

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["GET", "OPTIONS", "PATCH", "POST", "PUT"],
    allow_headers=["Authorization"],
)

# Workaround the stupid reverse proxy server issue from some hosting service.
# class PathCorrectionMiddleware(BaseHTTPMiddleware):
#     async def dispatch(self, request, call_next):
#         if request.url.path.startswith("//"):
#             request.scope["path"] = request.url.path[1:]
#         response = await call_next(request)
#         return response


# app.add_middleware(PathCorrectionMiddleware)


class OAuthTokenError(HTTPException):
    """RFC 6749 §5.2 error for /oauth2/token responses."""

    def __init__(self, error: str, error_description: str, status_code: int = 400):
        self.error = error
        self.error_description = error_description
        super().__init__(status_code=status_code, detail=error_description)


@app.exception_handler(OAuthTokenError)
def oauth_token_exception_handler(request, exc):
    return JSONResponse(
        {"error": exc.error, "error_description": exc.error_description},
        status_code=exc.status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.exception_handler(StarletteHTTPException)
def http_exception_handler(request, exc):
    return PlainTextResponse(str(exc.detail), status_code=exc.status_code)


@app.get("/example.html", include_in_schema=False)
def example_html():
    """A small, dependency-free HTML/JS page for manually testing the
    Launchpad-backed OIDC provider flow (/oauth2/login + /oauth2/token)."""
    return FileResponse(os.path.join(STATIC_DIR, "example.html"))


@app.post("/+request-token", response_class=PlainTextResponse)
def request_token(
    oauth_consumer_key: Annotated[str, Form()],
    oauth_signature_method: Annotated[str, Form()],
    oauth_signature: Annotated[str, Form()],
):
    data = {
        "oauth_consumer_key": oauth_consumer_key,
        "oauth_signature_method": oauth_signature_method,
        "oauth_signature": oauth_signature,
    }

    response = requests.post(
        f"{LAUNCHPAD_URL}/+request-token",
        data=data,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )

    if response.status_code == requests.codes.ok:
        return response.text

    raise HTTPException(status_code=response.status_code, detail=response.text)


@app.get("/+authorize-token", response_class=RedirectResponse)
def authorize_token(
    oauth_token: Annotated[str, Query()],
    allow_permission: str = None,
    oauth_callback: str = None,
):
    params = {"oauth_token": oauth_token}

    if allow_permission:
        params["allow_permission"] = allow_permission

    if oauth_callback:
        params["oauth_callback"] = oauth_callback

    return f"{LAUNCHPAD_URL}/+authorize-token?" + urllib.parse.urlencode(params)


@app.post("/+access-token", response_class=PlainTextResponse)
def access_token(
    oauth_token: Annotated[str, Form()],
    oauth_consumer_key: Annotated[str, Form()],
    oauth_signature_method: Annotated[str, Form()],
    oauth_signature: Annotated[str, Form()],
):
    data = {
        "oauth_token": oauth_token,
        "oauth_consumer_key": oauth_consumer_key,
        "oauth_signature_method": oauth_signature_method,
        "oauth_signature": oauth_signature,
    }

    response = requests.post(
        f"{LAUNCHPAD_URL}/+access-token",
        data=data,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == requests.codes.ok:
        return response.text

    raise HTTPException(status_code=response.status_code, detail=response.text)


# --- Built-in OIDC Provider endpoints (Launchpad backend) -----------------


@app.get("/.well-known/openid-configuration", response_class=JSONResponse)
def oidc_provider_discovery(request: Request = None):
    """Standard OIDC discovery document. Point Concourse at this proxy by
    setting the OIDC connector issuer to PROXY_BASE_URL."""
    base = effective_base_url(request)
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth2/login",
        "token_endpoint": f"{base}/oauth2/token",
        "userinfo_endpoint": f"{base}/oauth2/userinfo",
        "jwks_uri": f"{base}/oauth2/jwks",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "client_secret_basic",
            "none",
        ],
        "claims_supported": [
            "sub",
            "username",
            "user_id",
            "name",
            "email",
            "email_verified",
            "groups",
            "iss",
            "aud",
            "exp",
            "iat",
            "nonce",
        ],
        "code_challenge_methods_supported": ["S256"],
    }


@app.get("/oauth2/jwks", response_class=JSONResponse)
def launchpad_jwks():
    """JWKS endpoint — clients fetch this to verify id_token RS256 signatures."""
    return JSONResponse(
        _jwks_document(),
        headers={"Cache-Control": "public, max-age=300"},
    )


def _require_oidc_clients() -> dict[str, OidcClientConfig]:
    if not OIDC_CLIENTS:
        raise HTTPException(
            status_code=500,
            detail="No OIDC clients configured: set PROXY_OIDC_CLIENT_ID or PROXY_OIDC_CLIENTS",
        )
    return OIDC_CLIENTS


def _resolve_login_client_id(client_id: Optional[str]) -> str:
    clients = _require_oidc_clients()
    if client_id is not None and client_id != "":
        if client_id not in clients:
            raise HTTPException(status_code=400, detail="Unknown client_id")
        return client_id
    if PROXY_OIDC_CLIENT_ID and PROXY_OIDC_CLIENT_ID in clients:
        return PROXY_OIDC_CLIENT_ID
    if len(clients) == 1:
        return next(iter(clients))
    raise HTTPException(status_code=400, detail="client_id is required")


@app.get("/oauth2/login")
def oauth2_launchpad_login(
    request: Request,
    response_type: str = "code",
    client_id: Optional[str] = None,
    redirect_uri: Optional[str] = None,
    state: Optional[str] = None,
    nonce: Optional[str] = None,
    scope: Optional[str] = None,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
):
    """OIDC authorization endpoint — kicks off the Launchpad OAuth 1.0a
    three-legged flow on behalf of the client. The proxy is the
    OAuth 1.0a consumer; callers only need to speak standard OIDC."""
    _require_jwt_secret()
    _fernet()
    effective_client_id = _resolve_login_client_id(client_id)
    _require_allowed_origin(redirect_uri, request)
    oauth_consumer_key = _dynamic_consumer_key(effective_client_id, redirect_uri)

    request_token_data = _oauth1_params(
        oauth_consumer_key,
        LP_CONSUMER_SECRET,
        signature_method=LP_SIGNATURE_METHOD,
        http_method="POST",
        url=f"{LAUNCHPAD_URL}/+request-token",
        callback=None,
    )
    response = requests.post(
        f"{LAUNCHPAD_URL}/+request-token",
        data=request_token_data,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code != requests.codes.ok:
        logger.error(
            "Launchpad +request-token failed: HTTP %s", response.status_code
        )
        raise HTTPException(status_code=response.status_code, detail=response.text)

    req = dict(urllib.parse.parse_qsl(response.text))
    req_token = req.get("oauth_token")
    req_token_secret = req.get("oauth_token_secret")
    if not req_token or not req_token_secret:
        raise HTTPException(
            status_code=502,
            detail=f"Unexpected response from Launchpad +request-token: {response.text}",
        )

    session_token = _sign_jwt(
        {
            "typ": "lp-login-session",
            "req_token": req_token,
            "req_token_secret": req_token_secret,
            "oauth_consumer_key": oauth_consumer_key,
            "client_id": effective_client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "nonce": nonce,
            "scope": scope,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        },
        LOGIN_SESSION_TTL_SECONDS,
    )
    callback_url = (
        effective_base_url(request)
        + "/oauth2/callback?"
        + urllib.parse.urlencode({"session": session_token})
    )
    params = {"oauth_token": req_token, "oauth_callback": callback_url}
    if LP_ALLOW_PERMISSION:
        params = list(params.items()) + [("allow_permission", p) for p in LP_ALLOW_PERMISSION]
    return RedirectResponse(
        f"{LAUNCHPAD_URL}/+authorize-token?" + urllib.parse.urlencode(params)
    )


@app.get("/oauth2/callback")
def oauth2_launchpad_callback(
    session: Annotated[str, Query()],
    oauth_token: Annotated[str | None, Query()] = None,
):
    """Completes the Launchpad OAuth 1.0a handshake, fetches the user
    profile, then issues a short-lived encrypted authorization code and
    redirects to the client's redirect_uri."""
    claims = _verify_jwt(session)
    if claims.get("typ") != "lp-login-session":
        raise HTTPException(status_code=400, detail="Invalid login session token")
    # Launchpad does not always append oauth_token to the callback URL;
    # fall back to the req_token stored in the session JWT.
    if oauth_token is None:
        oauth_token = claims.get("req_token")
    elif claims.get("req_token") != oauth_token:
        raise HTTPException(
            status_code=400, detail="oauth_token does not match the login session"
        )
    oauth_consumer_key = claims.get("oauth_consumer_key", LP_CONSUMER_KEY)

    access_token_data = _oauth1_params(
        oauth_consumer_key,
        LP_CONSUMER_SECRET,
        token=oauth_token,
        token_secret=claims["req_token_secret"],
        signature_method=LP_SIGNATURE_METHOD,
        http_method="POST",
        url=f"{LAUNCHPAD_URL}/+access-token",
    )
    response = requests.post(
        f"{LAUNCHPAD_URL}/+access-token",
        data=access_token_data,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code != requests.codes.ok:
        logger.error(
            "Launchpad +access-token failed: HTTP %s", response.status_code
        )
        raise HTTPException(status_code=response.status_code, detail=response.text)

    access = dict(urllib.parse.parse_qsl(response.text))
    lp_token = access.get("oauth_token")
    lp_token_secret = access.get("oauth_token_secret")
    if not lp_token or not lp_token_secret:
        raise HTTPException(
            status_code=502,
            detail=f"Unexpected response from Launchpad +access-token: {response.text}",
        )

    user = _lp_fetch_me(lp_token, lp_token_secret, oauth_consumer_key)

    encrypted_cred = (
        _fernet()
        .encrypt(
            json.dumps(
                {
                    "oauth_token": lp_token,
                    "oauth_token_secret": lp_token_secret,
                    "oauth_consumer_key": oauth_consumer_key,
                }
            ).encode()
        )
        .decode()
    )

    code = _sign_jwt(
        {
            "typ": "lp-code",
            "client_id": claims.get("client_id", PROXY_OIDC_CLIENT_ID),
            "redirect_uri": claims.get("redirect_uri"),
            "nonce": claims.get("nonce"),
            "scope": claims.get("scope", "openid profile"),
            "code_challenge": claims.get("code_challenge"),
            "code_challenge_method": claims.get("code_challenge_method"),
            "lp_cred": encrypted_cred,
            "user": user,
        },
        PROXY_CODE_TTL_SECONDS,
    )

    redirect_uri = claims.get("redirect_uri")
    if redirect_uri:
        params = {"code": code}
        if claims.get("state"):
            params["state"] = claims["state"]
        return RedirectResponse(redirect_uri + "?" + urllib.parse.urlencode(params))

    return JSONResponse({"code": code})


def _parse_basic_client_credentials(
    authorization: Optional[str],
) -> tuple[Optional[str], Optional[str]]:
    if not authorization or not authorization.lower().startswith("basic "):
        return None, None
    encoded = authorization[6:].strip()
    if not encoded:
        raise HTTPException(status_code=401, detail="Invalid Basic authorization header")
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True).decode(
            "utf-8"
        )
    except Exception as exc:
        raise HTTPException(
            status_code=401, detail="Invalid Basic authorization header"
        ) from exc
    if ":" not in decoded:
        raise HTTPException(status_code=401, detail="Invalid Basic authorization header")
    raw_id, raw_secret = decoded.split(":", 1)
    return urllib.parse.unquote(raw_id), urllib.parse.unquote(raw_secret)


def _resolve_token_client(
    client_id: Optional[str],
    client_secret: Optional[str],
    authorization: Optional[str],
) -> tuple[str, OidcClientConfig, Optional[str]]:
    if not isinstance(authorization, str):
        authorization = None

    try:
        basic_client_id, basic_client_secret = _parse_basic_client_credentials(
            authorization
        )
    except HTTPException as exc:
        raise OAuthTokenError(
            "invalid_client", str(exc.detail), status_code=exc.status_code
        ) from exc
    if basic_client_secret is not None and client_secret is not None:
        raise OAuthTokenError(
            "invalid_request",
            "Multiple client authentication methods are not supported",
            status_code=400,
        )
    if (
        basic_client_id is not None
        and client_id is not None
        and basic_client_id != client_id
    ):
        raise OAuthTokenError(
            "invalid_request", "Conflicting client_id values", status_code=400
        )

    try:
        clients = _require_oidc_clients()
    except HTTPException as exc:
        raise OAuthTokenError(
            "server_error", str(exc.detail), status_code=exc.status_code
        ) from exc
    resolved_client_id = (
        basic_client_id if basic_client_id is not None else client_id
    )
    if resolved_client_id is not None and resolved_client_id != "":
        effective_client_id = resolved_client_id
    elif PROXY_OIDC_CLIENT_ID and PROXY_OIDC_CLIENT_ID in clients:
        effective_client_id = PROXY_OIDC_CLIENT_ID
    elif len(clients) == 1:
        effective_client_id = next(iter(clients))
    else:
        raise OAuthTokenError(
            "invalid_request", "client_id is required", status_code=400
        )

    client_cfg = clients.get(effective_client_id)
    if client_cfg is None:
        raise OAuthTokenError("invalid_client", "Invalid client_id", status_code=401)

    provided_secret = (
        basic_client_secret if basic_client_secret is not None else client_secret
    )
    return effective_client_id, client_cfg, provided_secret


def _issue_token_response(
    effective_client_id: str,
    user: dict,
    lp_cred: str,
    oauth_consumer_key: str,
    scope: str,
    nonce: Optional[str] = None,
    include_refresh_token: bool = False,
) -> dict:
    groups = user.get("groups", [])
    now = int(time.time())

    id_token = _sign_id_token(
        {
            "iss": PROXY_JWT_ISSUER,
            "aud": effective_client_id,
            "sub": user["sub"],
            "username": user.get("username", user["sub"]),
            "user_id": user.get("user_id", user["sub"]),
            "name": user["name"],
            "groups": groups,
            "iat": now,
            "exp": now + PROXY_JWT_TTL_SECONDS,
            **({"email": user["email"]} if user.get("email") else {}),
            **({"email_verified": user["email_verified"]} if user.get("email") else {}),
            **({"nonce": nonce} if nonce else {}),
        }
    )

    access_token = _sign_jwt(
        {
            "typ": "lp-access",
            "aud": PROXY_JWT_AUDIENCE,
            "sub": user["sub"],
            "username": user.get("username", user["sub"]),
            "user_id": user.get("user_id", user["sub"]),
            "lp_oauth_consumer_key": oauth_consumer_key,
            "name": user["name"],
            "groups": groups,
            "lp_cred": lp_cred,
            **({"email": user["email"]} if user.get("email") else {}),
            **({"email_verified": user["email_verified"]} if user.get("email") else {}),
        },
        PROXY_JWT_TTL_SECONDS,
    )

    payload = {
        "access_token": access_token,
        "id_token": id_token,
        "token_type": "bearer",
        "expires_in": PROXY_JWT_TTL_SECONDS,
    }
    if include_refresh_token:
        payload["refresh_token"] = _sign_jwt(
            {
                "typ": "lp-refresh",
                "aud": PROXY_JWT_AUDIENCE,
                "client_id": effective_client_id,
                "sub": user["sub"],
                "scope": scope,
                "lp_cred": lp_cred,
            },
            PROXY_REFRESH_TTL_SECONDS,
        )
    return payload


def _set_no_store_headers(response: Optional[Response]) -> None:
    if response is not None:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"


@app.post("/oauth2/token", response_class=JSONResponse)
def oauth2_launchpad_token(
    grant_type: Annotated[str, Form()],
    code: Annotated[Optional[str], Form()] = None,
    redirect_uri: Annotated[Optional[str], Form()] = None,
    client_id: Annotated[Optional[str], Form()] = None,
    client_secret: Annotated[Optional[str], Form()] = None,
    code_verifier: Annotated[Optional[str], Form()] = None,
    refresh_token: Annotated[Optional[str], Form()] = None,
    authorization: Annotated[Optional[str], Header()] = None,
    response: Response = None,
):
    """OIDC token endpoint. Exchanges an authorization code or refresh token
    for id_token + access_token (with RFC 6749 JSON errors and no-store)."""
    if grant_type not in ("authorization_code", "refresh_token"):
        raise OAuthTokenError(
            "unsupported_grant_type",
            f"Unsupported grant_type: {grant_type}",
            status_code=400,
        )

    if grant_type == "refresh_token":
        if not refresh_token:
            raise OAuthTokenError(
                "invalid_request", "refresh_token is required", status_code=400
            )
        effective_client_id, client_cfg, provided_secret = _resolve_token_client(
            client_id, client_secret, authorization
        )
        if not provided_secret or not client_cfg.client_secret or not secrets.compare_digest(
            provided_secret, client_cfg.client_secret
        ):
            raise OAuthTokenError(
                "invalid_client",
                "Valid client_secret is required",
                status_code=401,
            )
        try:
            refresh_claims = _verify_jwt(refresh_token, audience=PROXY_JWT_AUDIENCE)
        except HTTPException as exc:
            raise OAuthTokenError(
                "invalid_grant", str(exc.detail), status_code=400
            ) from exc
        if (
            refresh_claims.get("typ") != "lp-refresh"
            or "lp_cred" not in refresh_claims
            or refresh_claims.get("client_id") != effective_client_id
        ):
            raise OAuthTokenError(
                "invalid_grant", "Invalid refresh_token", status_code=400
            )
        try:
            cred = json.loads(
                _fernet().decrypt(refresh_claims["lp_cred"].encode()).decode()
            )
            oauth_consumer_key = cred.get("oauth_consumer_key", effective_client_id)
            oauth_token = cred["oauth_token"]
            oauth_token_secret = cred["oauth_token_secret"]
        except HTTPException:
            raise
        except Exception as exc:
            raise OAuthTokenError(
                "invalid_grant", "Invalid encrypted credential", status_code=400
            ) from exc
        try:
            user = _lp_fetch_me(oauth_token, oauth_token_secret, oauth_consumer_key)
        except LaunchpadAuthError as exc:
            raise OAuthTokenError(
                "invalid_grant", str(exc.detail), status_code=400
            ) from exc
        except HTTPException as exc:
            raise OAuthTokenError(
                "temporarily_unavailable", str(exc.detail), status_code=502
            ) from exc

        _set_no_store_headers(response)
        return _issue_token_response(
            effective_client_id=effective_client_id,
            user=user,
            lp_cred=refresh_claims["lp_cred"],
            oauth_consumer_key=oauth_consumer_key,
            scope=refresh_claims.get("scope", "openid profile email"),
            include_refresh_token=True,
        )

    if not code:
        raise OAuthTokenError("invalid_request", "code is required", status_code=400)

    effective_client_id, client_cfg, provided_secret = _resolve_token_client(
        client_id, client_secret, authorization
    )

    try:
        code_claims = _verify_jwt(code)
    except HTTPException as exc:
        raise OAuthTokenError(
            "invalid_grant", str(exc.detail), status_code=400
        ) from exc
    if code_claims.get("typ") != "lp-code":
        raise OAuthTokenError(
            "invalid_grant", "Invalid authorization code", status_code=400
        )

    # Validate client binding
    if code_claims.get("client_id") != effective_client_id:
        raise OAuthTokenError("invalid_grant", "client_id mismatch", status_code=400)
    if code_claims.get("redirect_uri") and code_claims["redirect_uri"] != redirect_uri:
        raise OAuthTokenError("invalid_grant", "redirect_uri mismatch", status_code=400)

    # Authenticate the client
    is_confidential = provided_secret is not None
    if is_confidential:
        if not client_cfg.client_secret or not secrets.compare_digest(
            provided_secret, client_cfg.client_secret
        ):
            raise OAuthTokenError(
                "invalid_client", "Invalid client_secret", status_code=401
            )
    else:
        # PKCE without client_secret is permitted only for the default legacy
        # client serving the same-origin <PROXY_BASE_URL>/example.html test page.
        effective_redirect = redirect_uri or code_claims.get("redirect_uri")
        is_same_origin_example = (
            client_cfg.is_legacy_default
            and _is_example_html_redirect_uri(effective_redirect)
            and _is_example_html_redirect_uri(code_claims.get("redirect_uri"))
            and bool(code_claims.get("code_challenge"))
        )
        if not is_same_origin_example or not code_verifier:
            raise OAuthTokenError(
                "invalid_client", "client_secret is required", status_code=401
            )

    # Verify PKCE if code_challenge was stored
    if code_claims.get("code_challenge"):
        if not code_verifier:
            raise OAuthTokenError(
                "invalid_grant", "code_verifier required (PKCE)", status_code=400
            )
        digest = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()
        ).rstrip(b"=").decode()
        if digest != code_claims["code_challenge"]:
            raise OAuthTokenError(
                "invalid_grant", "code_verifier mismatch", status_code=400
            )

    _set_no_store_headers(response)
    return _issue_token_response(
        effective_client_id=effective_client_id,
        user=code_claims["user"],
        lp_cred=code_claims["lp_cred"],
        oauth_consumer_key=code_claims.get("oauth_consumer_key") or effective_client_id,
        scope=code_claims.get("scope", "openid profile email"),
        nonce=code_claims.get("nonce"),
        include_refresh_token=is_confidential,
    )


@app.get("/oauth2/userinfo", response_class=JSONResponse)
def oauth2_launchpad_userinfo(
    authorization: Union[str, None] = Header(default=None),
):
    """OIDC userinfo endpoint — returns the user profile embedded in the
    access_token issued by /oauth2/token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    token = authorization[len("Bearer "):]
    claims = _verify_jwt(token, audience=PROXY_JWT_AUDIENCE)
    if claims.get("typ") != "lp-access":
        raise HTTPException(status_code=401, detail="Not a valid Launchpad access token")
    groups = claims.get("groups", [])
    return {
        "sub": claims.get("sub"),
        "username": claims.get("username", claims.get("sub")),
        "user_id": claims.get("user_id", claims.get("sub")),
        "lp_oauth_consumer_key": claims.get("lp_oauth_consumer_key"),
        "name": claims.get("name"),
        "groups": groups,
        **({"email": claims["email"]} if claims.get("email") else {}),
        **({"email_verified": claims["email_verified"]} if claims.get("email") else {}),
    }


@app.get("/devel/{api:path}", response_class=JSONResponse)
async def devel_get(
    request: Request, api: str, authorization: Union[str, None] = Header(default=None)
):
    headers = {}
    resolved_authorization = _resolve_authorization_header(authorization)
    if resolved_authorization:
        headers["Authorization"] = resolved_authorization
    response = requests.get(
        f"{LAUNCHPAD_API}/devel/{api}",
        headers=headers,
        params=request.query_params,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == requests.codes.ok:
        return json.loads(response.text)
    raise HTTPException(status_code=response.status_code, detail=response.text)


@app.post("/devel/{api:path}", response_class=JSONResponse)
async def devel_post(
    request: Request, api: str, authorization: Union[str, None] = Header(default=None)
):
    headers = {}
    resolved_authorization = _resolve_authorization_header(authorization)
    if resolved_authorization:
        headers["Authorization"] = resolved_authorization
    payload = await request.form()
    response = requests.post(
        f"{LAUNCHPAD_API}/devel/{api}",
        headers=headers,
        params=request.query_params,
        data=payload,
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == requests.codes.ok:
        return json.loads(response.text)
    raise HTTPException(status_code=response.status_code, detail=response.text)


@app.patch("/devel/{api:path}", response_class=JSONResponse)
async def devel_patch(
    request: Request, api: str, authorization: Union[str, None] = Header(default=None)
):
    headers = {}
    resolved_authorization = _resolve_authorization_header(authorization)
    if resolved_authorization:
        headers["Authorization"] = resolved_authorization
    payload = await request.json()
    response = requests.patch(
        f"{LAUNCHPAD_API}/devel/{api}",
        headers=headers,
        params=request.query_params,
        data=json.dumps(payload),
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == requests.codes.ok:
        return json.loads(response.text)
    raise HTTPException(status_code=response.status_code, detail=response.text)


@app.put("/devel/{api:path}", response_class=JSONResponse)
async def devel_put(
    request: Request, api: str, authorization: Union[str, None] = Header(default=None)
):
    headers = {}
    resolved_authorization = _resolve_authorization_header(authorization)
    if resolved_authorization:
        headers["Authorization"] = resolved_authorization
    payload = await request.json()
    response = requests.put(
        f"{LAUNCHPAD_API}/devel/{api}",
        headers=headers,
        params=request.query_params,
        data=json.dumps(payload),
        timeout=LP_REQUEST_TIMEOUT_SECONDS,
    )
    if response.status_code == requests.codes.ok:
        return json.loads(response.text)
    raise HTTPException(status_code=response.status_code, detail=response.text)
