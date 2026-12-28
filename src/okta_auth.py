"""Authentication for the Okta Management API.

Two methods; the client picks one from .env:

1. OAuth 2.0 service app (recommended): client credentials grant with private_key_jwt.
   - The key pair is generated locally (python -m src.okta_auth keygen). Only the PUBLIC
     key is pasted into Okta, so the private key never leaves this machine.
   - Each token request carries a short-lived JWT ("client assertion") signed with the
     private key. Okta verifies it with the public key and returns a 1-hour access token.
   - Least privilege twice over: the token only carries the scopes we ask for, and
     dry-runs ask for READ scopes only, so a dry-run token can't change anything even if
     a bug tried to. Okta also intersects the scopes with the app's admin role.
2. SSWS API token (legacy fallback): a long-lived token with all the permissions of the
   admin who created it. Kept for orgs where a service app isn't an option.

Commands:
    python -m src.okta_auth keygen     # create the key pair, print the public JWK for Okta
    python -m src.okta_auth check      # read-only connection test against the live org

Reference (checked 2026-12): developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import jwt
import requests
from jwt.algorithms import RSAAlgorithm

from src.okta_client import ROOT, OktaAPIError, register_secret

DEFAULT_KEY_PATH = "private/okta_service_app.jwk.json"

# Scopes per operation, as listed in the Okta API reference.
READ_SCOPES = ["okta.users.read", "okta.groups.read", "okta.logs.read", "okta.roles.read"]
WRITE_SCOPES = ["okta.users.manage", "okta.groups.manage"]

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_LIFETIME_SECONDS = 300   # Okta allows up to 1 hour; short is safer if one ever leaks
REFRESH_MARGIN_SECONDS = 60        # get a new access token a minute before the old one expires


class OktaAuthError(OktaAPIError):
    """Token request failed. The message includes a hint for the usual setup mistakes."""


# --------------------------------------------------------------------------- keys


def jwk_thumbprint(public_jwk: dict) -> str:
    """RFC 7638 thumbprint: a stable key ID derived from the public key itself."""
    members = {k: public_jwk[k] for k in ("e", "kty", "n")}
    digest = hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def generate_keypair(private_path: Path, force: bool = False) -> dict:
    """Create an RSA-2048 key pair. Saves the private JWK, returns the public JWK for Okta."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    if private_path.exists() and not force:
        raise FileExistsError(f"{private_path} already exists; refusing to overwrite a key Okta may trust. "
                              "Use --force only if you will also replace the public key in Okta.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    private_jwk = json.loads(RSAAlgorithm.to_jwk(key))
    kid = jwk_thumbprint(public_jwk)
    for jwk_dict in (public_jwk, private_jwk):
        jwk_dict.pop("key_ops", None)  # RFC 7517: don't combine key_ops with use
        jwk_dict.update({"kid": kid, "use": "sig", "alg": "RS256"})
    private_path.parent.mkdir(parents=True, exist_ok=True)
    # Create the file owner-only (0600) from the start, like an SSH key, so there is no moment where
    # other local accounts can read it. Windows ignores the mode bits; NTFS ACLs apply there instead.
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(private_jwk, indent=2))
    if os.name == "posix":
        os.chmod(private_path, 0o600)  # also tightens a file that already existed (--force)
    return public_jwk


def load_private_key(path: Path, key_id: str = "") -> tuple[Any, str]:
    """Load a private key from a JWK (.json, includes kid) or PEM file. Returns (key, kid)."""
    from cryptography.hazmat.primitives import serialization

    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        data = json.loads(text)
        if "d" not in data:
            raise ValueError(f"{path} is a PUBLIC key; the client needs the private key file")
        return RSAAlgorithm.from_jwk(data), key_id or data.get("kid", "")
    return serialization.load_pem_private_key(text.encode(), password=None), key_id


# ------------------------------------------------------------------- auth methods


class ApiTokenAuth:
    """Legacy SSWS API token."""

    description = "SSWS API token"
    refreshable = False

    def __init__(self, token: str):
        register_secret(token)
        self._token = token

    def authorization(self) -> str:
        return f"SSWS {self._token}"

    def invalidate(self) -> None:
        """Nothing to refresh: an API token is long-lived."""


_HINTS = {
    "invalid_client": "Check OKTA_CLIENT_ID, and that the public key in Okta (General tab > Public Keys) "
                      "matches the private key file (same kid). Client authentication must be "
                      "'Public key / Private key'.",
    "invalid_scope": "Grant these scopes in Okta: Applications > your service app > Okta API Scopes "
                     "(click Grant on each one).",
    "consent_required": "No requested scope is granted yet. In Okta: Applications > your service app > "
                        "Okta API Scopes, click Grant on each one.",
    "invalid_dpop_proof": "This app requires DPoP. For this lab, untick 'Require Demonstrating Proof of "
                          "Possession (DPoP) header in token requests' in the app's General tab.",
    "unauthorized_client": "The app must be an 'API Services' app with the Client Credentials grant.",
}


class ServiceAppAuth:
    """OAuth 2.0 client credentials with a private_key_jwt client assertion."""

    description = "OAuth 2.0 service app (private_key_jwt)"
    refreshable = True

    def __init__(self, org_url: str, client_id: str, private_key: Any, key_id: str, scopes: list[str],
                 session: Any = None, clock: Callable[[], float] = time.time):
        self.token_url = org_url.rstrip("/") + "/oauth2/v1/token"
        self.client_id = client_id
        self.scopes = list(scopes)
        self._private_key = private_key   # kept in memory only, never logged
        self._key_id = key_id
        self._session = session if session is not None else requests.Session()
        self._clock = clock
        self._access_token: str | None = None
        self._expires_at = 0.0
        self.granted_scopes: list[str] = []

    def client_assertion(self) -> str:
        """A signed JWT proving we hold the private key. Single use (jti) and short-lived."""
        now = int(self._clock())
        claims = {"iss": self.client_id, "sub": self.client_id, "aud": self.token_url,
                  "iat": now, "exp": now + ASSERTION_LIFETIME_SECONDS, "jti": uuid.uuid4().hex}
        headers = {"kid": self._key_id} if self._key_id else None
        assertion = jwt.encode(claims, self._private_key, algorithm="RS256", headers=headers)
        register_secret(assertion)
        return assertion

    def _fetch_token(self) -> None:
        form = {"grant_type": "client_credentials", "scope": " ".join(self.scopes),
                "client_assertion_type": CLIENT_ASSERTION_TYPE, "client_assertion": self.client_assertion()}
        try:
            resp = self._session.request("POST", self.token_url, data=form, timeout=30,
                                         headers={"Accept": "application/json",
                                                  "Content-Type": "application/x-www-form-urlencoded"})
        except (requests.ConnectionError, requests.Timeout) as exc:
            raise OktaAuthError(0, f"network error ({type(exc).__name__})", method="POST",
                                path="/oauth2/v1/token") from exc
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if resp.status_code != 200 or "access_token" not in data:
            error = data.get("error", "unknown_error")
            description = data.get("error_description", resp.reason or "")
            hint = _HINTS.get(error, "")
            if "dpop" in description.lower():
                hint = _HINTS["invalid_dpop_proof"]
            if error in ("invalid_scope", "consent_required"):
                hint += f" Requested: {' '.join(self.scopes)}"
            raise OktaAuthError(resp.status_code, f"{error}: {description}" + (f"\n  Hint: {hint}" if hint else ""),
                                error, method="POST", path="/oauth2/v1/token")
        self._access_token = data["access_token"]
        register_secret(self._access_token)  # mask it in any log line from now on
        self._expires_at = self._clock() + float(data.get("expires_in", 3600))
        self.granted_scopes = data.get("scope", "").split()

    def authorization(self) -> str:
        if self._access_token is None or self._clock() >= self._expires_at - REFRESH_MARGIN_SECONDS:
            self._fetch_token()
        return f"Bearer {self._access_token}"

    def invalidate(self) -> None:
        """Forget the cached token (e.g. after a 401) so the next call fetches a new one."""
        self._access_token = None


def build_auth(config: Any, *, allow_writes: bool, session: Any = None, clock: Callable[[], float] = time.time):
    """Pick the auth method from config. Write scopes are only requested for --apply runs."""
    if config.client_id:
        key_path = Path(config.private_key_path)
        if not key_path.is_absolute():
            key_path = ROOT / key_path
        private_key, kid = load_private_key(key_path, config.key_id)
        scopes = READ_SCOPES + (WRITE_SCOPES if allow_writes else [])
        return ServiceAppAuth(config.org_url, config.client_id, private_key, kid, scopes,
                              session=session, clock=clock)
    return ApiTokenAuth(config.token)


# --------------------------------------------------------------------------- CLI


def _keygen(args: argparse.Namespace) -> int:
    path = ROOT / args.out
    try:
        public_jwk = generate_keypair(path, force=args.force)
    except FileExistsError as exc:
        print(f"[x] {exc}")
        return 1
    print(f"[+] Private key saved to {args.out}  (gitignored: never commit or share it)\n")
    print("Paste this PUBLIC key into Okta (service app > General > Public Keys > Add key):\n")
    print(json.dumps(public_jwk, indent=2))
    print(f"\nkid: {public_jwk['kid']}")
    return 0


def _check(args: argparse.Namespace) -> int:
    """Read-only smoke test: get a token, list users and groups (counts only, no logins)."""
    from src.okta_client import ConfigError, OktaClient, OktaConfig, setup_logging

    setup_logging(args.verbose)
    try:
        config = OktaConfig.from_env()
        client = OktaClient(config, allow_writes=args.write_scopes)
    except (ConfigError, ValueError, FileNotFoundError) as exc:
        print(f"[x] {exc}")
        return 2
    print(f"org            : {config.host}")
    print(f"auth method    : {client.auth.description}")
    try:
        users = client.list_users()
        groups = client.list_groups()
    except OktaAPIError as exc:
        print(f"[x] {exc}")
        return 1
    # OAuth only. Not isinstance(): under `python -m src.okta_auth` this file runs as __main__, a
    # different module object from the src.okta_auth that OktaClient imported, so the classes differ.
    if getattr(client.auth, "refreshable", False):
        print(f"scopes granted : {' '.join(client.auth.granted_scopes)}")
    test_users = sum(u["profile"]["login"].lower().endswith("@example.test") for u in users)
    print(f"users visible  : {len(users)} ({test_users} @example.test; other logins not shown)")
    print(f"groups visible : {len(groups)}")
    print("[ok] connection works (read-only check, nothing was changed)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="generate the service app key pair")
    keygen.add_argument("--out", default=DEFAULT_KEY_PATH, help="private key file (relative to repo root)")
    keygen.add_argument("--force", action="store_true", help="overwrite an existing key file")
    keygen.set_defaults(func=_keygen)
    check = sub.add_parser("check", help="read-only connection test against the live org")
    check.add_argument("--write-scopes", action="store_true",
                       help="also request the manage scopes (still makes no changes)")
    check.add_argument("-v", "--verbose", action="store_true")
    check.set_defaults(func=_check)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
