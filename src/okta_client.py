"""Okta Management API client (live) and an offline fixture client (demo).

Both clients expose the same small set of methods, so every script in this repo
works in either mode:

    client = get_client(demo=args.demo)

Security design (read this before changing anything):

1. Credentials only come from .env / the environment, never from command-line
   arguments (that would leave them in shell history). Preferred auth is an OAuth 2.0
   service app with a locally generated private key (see src/okta_auth.py); a legacy
   SSWS API token also works. OktaConfig hides the token from repr(), so it can't leak
   through a debug print or a traceback.
2. Every method that changes Okta calls _guard_write() first. The guard refuses
   unless the org host EXACTLY matches OKTA_ALLOWED_ORG. Scripts also check this up
   front; the duplicate check is deliberate (defense in depth: a future script that
   forgets the check still can't write to the wrong org).
3. There is intentionally no delete_user() method. Leavers are suspended or
   deactivated, which is reversible and keeps the user's audit history.
4. Log output passes through SecretMaskingFilter, so even an accidental log line
   containing the token or a Slack webhook URL is redacted.
5. Pagination "next" links are only followed if they point at the same org host,
   so the token is never sent anywhere else.

API references (checked December 2026, developer.okta.com):
  Users / lifecycle / sessions / factors / role assignments / groups / System Log.
  Rate limits: Okta returns X-Rate-Limit-Limit/-Remaining/-Reset (Reset is UTC epoch
  seconds) and HTTP 429 when exceeded. Retry-After is honoured if present.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import quote, urlparse

import requests
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "demo" / "fixtures"
DEMO_STATE_PATH = ROOT / "out" / "demo_state.json"

MAX_RETRY_WAIT_SECONDS = 60.0

log = logging.getLogger("okta_lab")


# --------------------------------------------------------------------------- errors


class OktaAPIError(RuntimeError):
    """An Okta API call failed. Carries the HTTP status and Okta's errorSummary."""

    def __init__(self, status: int, summary: str, error_code: str | None = None,
                 method: str = "", path: str = ""):
        self.status = status
        self.summary = summary
        self.error_code = error_code
        detail = f"HTTP {status}" + (f" {error_code}" if error_code else "")
        super().__init__(f"Okta API {method} {path} failed: {detail}: {summary}".strip())


class WriteNotAllowed(RuntimeError):
    """The allowlist guard refused a write operation."""


class ConfigError(RuntimeError):
    """Required settings are missing or invalid."""


# ------------------------------------------------------------------ secret masking
# Why: logs end up in terminals, screenshots, CI output and bug reports. Masking at
# the logging layer means one forgotten log line can't leak a credential.

_SECRET_PATTERNS = [
    re.compile(r"(SSWS\s+)\S+", re.IGNORECASE),                  # Okta API token header
    re.compile(r"(https://hooks\.slack\.com/services/)\S+"),     # Slack webhook URLs
    re.compile(r"((?:api[_-]?token|authorization)[\"']?\s*[:=]\s*[\"']?)[^\s\"',]+",
               re.IGNORECASE),                                   # token=..., "Authorization": ...
]
_known_secrets: set[str] = set()


def register_secret(value: str | None) -> None:
    """Remember an exact secret value so it's masked wherever it appears."""
    if value and len(value) >= 6:
        _known_secrets.add(value)


def mask_secrets(text: str) -> str:
    for secret in _known_secrets:
        text = text.replace(secret, "****")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(r"\1****", text)
    return text


class SecretMaskingFilter(logging.Filter):
    """Logging filter that redacts secrets from every record before it's emitted."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args: still mask what we can
            message = str(record.msg)
        record.msg = mask_secrets(message)
        record.args = None
        return True


def setup_logging(verbose: bool = False) -> None:
    """Send log output to stderr through the masking filter."""
    handler = logging.StreamHandler()
    handler.addFilter(SecretMaskingFilter())
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.DEBUG if verbose else logging.WARNING)


# --------------------------------------------------------------- config and guard


def normalize_host(value: str) -> str:
    """'https://Your-Test-Org.okta.com/' -> 'your-test-org.okta.com'. Hostnames are case-insensitive."""
    value = (value or "").strip().lower()
    if "://" in value:
        value = urlparse(value).hostname or ""
    return value.strip("/")


@dataclass(frozen=True)
class OktaConfig:
    org_url: str
    allowed_org: str
    token: str = field(default="", repr=False)  # repr=False: never shows up in print(config) or tracebacks
    client_id: str = ""            # OAuth service app (preferred when set)
    private_key_path: str = ""     # private JWK/PEM file, normally under the gitignored private/ folder
    key_id: str = ""               # only needed for a PEM key without a kid

    @property
    def host(self) -> str:
        return normalize_host(self.org_url)

    @property
    def auth_method(self) -> str:
        return "oauth_service_app" if self.client_id else "api_token"

    @classmethod
    def from_env(cls, env_file: Path | None = ROOT / ".env") -> "OktaConfig":
        if env_file is not None:
            load_dotenv(env_file)

        def env(name: str) -> str:
            return os.getenv(name, "").strip()

        org_url, allowed = env("OKTA_ORG_URL").rstrip("/"), env("OKTA_ALLOWED_ORG")
        token, client_id = env("OKTA_API_TOKEN"), env("OKTA_CLIENT_ID")
        key_path = env("OKTA_PRIVATE_KEY_PATH") or "private/okta_service_app.jwk.json"
        missing = [name for name, value in (("OKTA_ORG_URL", org_url), ("OKTA_ALLOWED_ORG", allowed))
                   if not value]
        if not (client_id or token):
            missing.append("OKTA_CLIENT_ID (OAuth service app, recommended) or OKTA_API_TOKEN")
        if missing:
            raise ConfigError(f"Missing {', '.join(missing)} in .env (see .env.example), "
                              "or use --demo to run offline with fixtures.")
        if urlparse(org_url).scheme != "https":
            raise ConfigError("OKTA_ORG_URL must start with https:// (credentials must never go over plain HTTP).")
        if client_id:
            full_path = Path(key_path) if Path(key_path).is_absolute() else ROOT / key_path
            if not full_path.exists():
                raise ConfigError(f"OKTA_PRIVATE_KEY_PATH file not found: {key_path}. "
                                  "Create it with: python -m src.okta_auth keygen")
        register_secret(token)
        return cls(org_url=org_url, allowed_org=allowed, token=token, client_id=client_id,
                   private_key_path=key_path, key_id=env("OKTA_KEY_ID"))


def assert_org_allowed(org_url: str, allowed_org: str) -> None:
    """Refuse writes unless the org host exactly equals OKTA_ALLOWED_ORG.

    Why exact match: a substring or suffix check would let a different org whose name merely
    contains the allowed one, or 'your-test-org.okta.com.evil.example', through. Why a separate setting at all: if someone
    pastes a production URL + token into .env, the allowlist (which they'd have to
    change deliberately too) still blocks every write.
    """
    host, allowed = normalize_host(org_url), normalize_host(allowed_org)
    if not host or not allowed or host != allowed:
        raise WriteNotAllowed(
            f"Refusing to write: org host '{host or '?'}' does not exactly match "
            f"OKTA_ALLOWED_ORG '{allowed or '?'}'. Fix .env if this really is your test org.")


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _path_of(url: str) -> str:
    return urlparse(url).path or url


# --------------------------------------------------------------------- live client


class OktaClient:
    """Minimal Okta Management API client built on requests."""

    mode = "live"

    def __init__(self, config: OktaConfig, session: Any = None, *, auth: Any = None,
                 allow_writes: bool = False, max_retries: int = 4, timeout: float = 30.0,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.time):
        from src.okta_auth import build_auth  # local import: okta_auth imports this module

        self.config = config
        self.base_url = config.org_url.rstrip("/")
        self.max_retries = max_retries
        self.timeout = timeout
        self._sleep = sleep   # injectable so tests don't actually wait
        self._clock = clock
        self.session = session if session is not None else requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "corporate-identity-lab/0.1",
        })
        # The Authorization header is added per request (not stored on the session), so
        # OAuth access tokens can be refreshed and the token request itself carries none.
        # allow_writes=False -> OAuth asks for read-only scopes (dry-runs can't write).
        self.auth = auth if auth is not None else build_auth(config, allow_writes=allow_writes,
                                                             session=self.session, clock=clock)

    @property
    def target_label(self) -> str:
        return f"live org {self.config.host}"

    # -- safety -----------------------------------------------------------------

    def _guard_write(self) -> None:
        assert_org_allowed(self.config.org_url, self.config.allowed_org)

    # -- HTTP plumbing --------------------------------------------------------------

    def _retry_delay(self, resp: requests.Response, attempt: int) -> float:
        """How long to wait after a 429. Prefer what the server tells us."""
        retry_after = resp.headers.get("Retry-After", "")
        if retry_after.isdigit():
            return min(float(retry_after), MAX_RETRY_WAIT_SECONDS)
        reset = resp.headers.get("X-Rate-Limit-Reset", "")
        if reset.isdigit():
            # Reset is a UTC epoch timestamp; +1s absorbs small clock skew.
            wait = int(reset) - self._clock() + 1
            return min(max(wait, 1.0), MAX_RETRY_WAIT_SECONDS)
        return min(2.0 ** attempt, MAX_RETRY_WAIT_SECONDS)  # exponential backoff fallback

    def _request(self, method: str, path_or_url: str, *, params: dict | None = None,
                 body: dict | None = None) -> requests.Response:
        url = path_or_url if path_or_url.startswith("https://") else self.base_url + path_or_url
        if normalize_host(url) != self.config.host:
            # Never send the SSWS token to another host, even if a Link header says so.
            raise OktaAPIError(0, "refusing to send the API token to a different host",
                               method=method, path=_path_of(url))

        refreshed = False
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.session.request(method, url, params=params, json=body, timeout=self.timeout,
                                            headers={"Authorization": self.auth.authorization()})
            except (requests.ConnectionError, requests.Timeout) as exc:
                # Only GETs are retried on network errors: a POST might have succeeded
                # before the connection dropped, and we don't want to repeat it blindly.
                if method != "GET" or attempt >= self.max_retries:
                    raise OktaAPIError(0, f"network error ({type(exc).__name__})",
                                       method=method, path=_path_of(url)) from exc
                self._sleep(min(2.0 ** attempt, MAX_RETRY_WAIT_SECONDS))
                continue

            if resp.status_code == 401 and not refreshed and getattr(self.auth, "refreshable", False):
                # OAuth access token expired or was revoked early: get a new one, retry once.
                refreshed = True
                self.auth.invalidate()
                continue
            if resp.status_code == 429 and attempt < self.max_retries:
                # A 429 means Okta rejected the request without processing it, so
                # retrying is safe for any method.
                delay = self._retry_delay(resp, attempt)
                log.warning("Rate limited (429) on %s %s; waiting %.0fs (retry %d/%d)",
                            method, _path_of(url), delay, attempt + 1, self.max_retries)
                self._sleep(delay)
                continue
            if resp.status_code >= 500 and method == "GET" and attempt < self.max_retries:
                delay = min(2.0 ** attempt, MAX_RETRY_WAIT_SECONDS)
                log.warning("Okta returned %s on GET %s; retrying in %.0fs",
                            resp.status_code, _path_of(url), delay)
                self._sleep(delay)
                continue
            if resp.status_code >= 400:
                raise self._error(resp, method, url)
            return resp
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _error(resp: requests.Response, method: str, url: str) -> OktaAPIError:
        summary, code = resp.reason or "error", None
        try:
            data = resp.json()
            code = data.get("errorCode")
            summary = data.get("errorSummary") or summary
            causes = [c.get("errorSummary", "") for c in data.get("errorCauses") or []]
            if causes:
                summary += " (" + "; ".join(c for c in causes if c) + ")"
        except ValueError:
            pass
        return OktaAPIError(resp.status_code, summary, code, method=method, path=_path_of(url))

    def _paginate(self, path: str, params: dict | None = None) -> Iterator[Any]:
        """Yield items across pages by following Okta's Link: rel="next" header.

        Okta's docs say to always follow the server-provided next link rather than
        building cursors (or since/until windows) yourself.
        """
        url: str | None = path
        query = dict(params or {})
        while url:
            resp = self._request("GET", url, params=query)
            page = resp.json()
            if not page:
                return  # empty page: done (also stops System Log polling links, which never end)
            yield from page
            url = resp.links.get("next", {}).get("url")
            query = None  # the next link already carries the full query, incl. the 'after' cursor

    # -- users ------------------------------------------------------------------

    def list_users(self, search: str | None = None) -> list[dict]:
        """All users except DEPROVISIONED (Okta's default for an unfiltered list)."""
        params: dict[str, Any] = {"limit": 200}
        if search:
            params["search"] = search
        return list(self._paginate("/api/v1/users", params))

    def get_user(self, login_or_id: str) -> dict | None:
        """Fetch one user by id or login. Returns None if it doesn't exist."""
        try:
            return self._request("GET", f"/api/v1/users/{quote(login_or_id, safe='')}").json()
        except OktaAPIError as exc:
            if exc.status == 404:
                return None
            raise

    def create_user(self, profile: dict, activate: bool = False) -> dict:
        """Create a user. activate=False creates a STAGED user (no activation email)."""
        self._guard_write()
        return self._request("POST", "/api/v1/users",
                             params={"activate": str(activate).lower()},
                             body={"profile": profile}).json()

    def update_user_profile(self, user_id: str, profile: dict) -> dict:
        """Partial profile update (POST = only the given attributes change)."""
        self._guard_write()
        return self._request("POST", f"/api/v1/users/{user_id}", body={"profile": profile}).json()

    def suspend_user(self, user_id: str) -> None:
        """ACTIVE -> SUSPENDED. Blocks sign-in but keeps the account and its history."""
        self._guard_write()
        self._request("POST", f"/api/v1/users/{user_id}/lifecycle/suspend")

    def deactivate_user(self, user_id: str) -> None:
        """Any status -> DEPROVISIONED. Used for leavers that were never ACTIVE."""
        self._guard_write()
        self._request("POST", f"/api/v1/users/{user_id}/lifecycle/deactivate",
                      params={"sendEmail": "false"})

    def clear_sessions(self, user_id: str, revoke_oauth_tokens: bool = True) -> None:
        """Revoke the user's Okta sessions (and, by default, OAuth/OIDC tokens too)."""
        self._guard_write()
        self._request("DELETE", f"/api/v1/users/{user_id}/sessions",
                      params={"oauthTokens": str(revoke_oauth_tokens).lower()})

    def list_factors(self, user_id: str) -> list[dict]:
        return self._request("GET", f"/api/v1/users/{user_id}/factors").json()

    def list_admin_roles(self, user_id: str) -> list[dict]:
        return self._request("GET", f"/api/v1/users/{user_id}/roles").json()

    # -- groups -----------------------------------------------------------------

    def list_groups(self, q: str | None = None) -> list[dict]:
        params: dict[str, Any] = {"limit": 200}
        if q:
            params["q"] = q
        return list(self._paginate("/api/v1/groups", params))

    def find_group(self, name: str) -> dict | None:
        # q= is a prefix search, so filter for an exact name match locally.
        return next((g for g in self.list_groups(q=name) if g["profile"]["name"] == name), None)

    def create_group(self, name: str, description: str = "") -> dict:
        self._guard_write()
        return self._request("POST", "/api/v1/groups",
                             body={"profile": {"name": name, "description": description}}).json()

    def list_user_groups(self, user_id: str) -> list[dict]:
        return list(self._paginate(f"/api/v1/users/{user_id}/groups"))

    def add_user_to_group(self, group_id: str, user_id: str) -> None:
        self._guard_write()
        self._request("PUT", f"/api/v1/groups/{group_id}/users/{user_id}")

    def remove_user_from_group(self, group_id: str, user_id: str) -> None:
        self._guard_write()
        self._request("DELETE", f"/api/v1/groups/{group_id}/users/{user_id}")

    # -- system log -------------------------------------------------------------

    def get_system_log(self, since: datetime, until: datetime | None = None,
                       filter_expr: str | None = None, limit: int = 1000) -> list[dict]:
        """Bounded System Log query (since + until), oldest first.

        We always send 'until' so the query is bounded: Okta's polling mode (no until)
        returns a next link forever, even when there are no new events.
        """
        until = until or datetime.now(timezone.utc)
        params: dict[str, Any] = {"since": _utc_iso(since), "until": _utc_iso(until),
                                  "sortOrder": "ASCENDING", "limit": min(limit, 1000)}
        if filter_expr:
            params["filter"] = filter_expr
        return list(self._paginate("/api/v1/logs", params))


# ------------------------------------------------------------- offline demo client


def load_fixture_state(fixtures_dir: Path = FIXTURES_DIR) -> dict:
    def read(name: str, default: Any) -> Any:
        path = fixtures_dir / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default

    return {
        "meta": read("meta.json", {}),
        "users": read("users.json", []),
        "groups": read("groups.json", []),
        "memberships": read("memberships.json", {}),   # group_id -> [user_id, ...]
        "factors": read("factors.json", {}),           # user_id -> [factor, ...]
        "roles": read("roles.json", {}),               # user_id -> [role assignment, ...]
        "system_log": read("system_log.json", []),
    }


def _demo_id(prefix: str, seed: str) -> str:
    """Deterministic Okta-looking IDs so demo output is identical on every run."""
    return prefix + hashlib.sha1(seed.encode()).hexdigest()[:17]


class FixtureClient:
    """Offline stand-in for OktaClient, backed by demo/fixtures/*.json.

    Writes change an in-memory copy of the fixtures and, if state_path is set, save it
    to out/demo_state.json so consecutive demo steps (JML apply -> access review) see
    each other's changes. It never touches the network and needs no credentials.
    It mimics a few real Okta rules (e.g. only ACTIVE users can be suspended, BUILT_IN
    groups can't be edited) so the scripts' error handling gets exercised offline too.
    """

    mode = "demo"
    target_label = "demo fixtures (offline, no network)"

    def __init__(self, fixtures_dir: Path = FIXTURES_DIR, state_path: Path | None = None,
                 state: dict | None = None):
        self.state_path = state_path
        if state is not None:
            self.state = copy.deepcopy(state)
        elif state_path is not None and state_path.exists():
            self.state = json.loads(state_path.read_text(encoding="utf-8"))
        else:
            self.state = load_fixture_state(fixtures_dir)
        self.writes: list[tuple] = []  # every write call, so tests can assert "no writes"

    # -- helpers ----------------------------------------------------------------

    @property
    def as_of(self) -> datetime | None:
        value = self.state.get("meta", {}).get("as_of")
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None

    def _now(self) -> str:
        return _utc_iso(datetime.now(timezone.utc))

    def _save(self) -> None:
        if self.state_path is not None:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")

    def _write(self, name: str, *args: Any) -> None:
        self.writes.append((name, *args))

    def _user(self, user_id: str) -> dict:
        for user in self.state["users"]:
            if user["id"] == user_id:
                return user
        raise OktaAPIError(404, f"Not found: Resource not found: {user_id} (User)", "E0000007")

    def _group(self, group_id: str) -> dict:
        for group in self.state["groups"]:
            if group["id"] == group_id:
                return group
        raise OktaAPIError(404, f"Not found: Resource not found: {group_id} (UserGroup)", "E0000007")

    # -- users ------------------------------------------------------------------

    def list_users(self, search: str | None = None) -> list[dict]:
        return [copy.deepcopy(u) for u in self.state["users"] if u["status"] != "DEPROVISIONED"]

    def get_user(self, login_or_id: str) -> dict | None:
        key = login_or_id.lower()
        for user in self.state["users"]:
            if user["id"] == login_or_id or user["profile"]["login"].lower() == key:
                return copy.deepcopy(user)
        return None

    def create_user(self, profile: dict, activate: bool = False) -> dict:
        self._write("create_user", profile["login"])
        if self.get_user(profile["login"]):
            raise OktaAPIError(400, "Api validation failed: login (An object with this field already exists)",
                               "E0000001")
        user = {"id": _demo_id("00u", profile["login"]),
                "status": "ACTIVE" if activate else "STAGED",
                "created": self._now(), "activated": None, "lastLogin": None,
                "profile": dict(profile)}
        self.state["users"].append(user)
        self._save()
        return copy.deepcopy(user)

    def update_user_profile(self, user_id: str, profile: dict) -> dict:
        self._write("update_user_profile", user_id, dict(profile))
        user = self._user(user_id)
        user["profile"].update(profile)
        self._save()
        return copy.deepcopy(user)

    def suspend_user(self, user_id: str) -> None:
        self._write("suspend_user", user_id)
        user = self._user(user_id)
        if user["status"] != "ACTIVE":  # same rule as the real API
            raise OktaAPIError(400, "Cannot suspend a user that is not active", "E0000001")
        user["status"] = "SUSPENDED"
        self._save()

    def deactivate_user(self, user_id: str) -> None:
        self._write("deactivate_user", user_id)
        user = self._user(user_id)
        user["status"] = "DEPROVISIONED"
        self._save()

    def clear_sessions(self, user_id: str, revoke_oauth_tokens: bool = True) -> None:
        self._write("clear_sessions", user_id)
        self._user(user_id)

    def list_factors(self, user_id: str) -> list[dict]:
        return copy.deepcopy(self.state["factors"].get(user_id, []))

    def list_admin_roles(self, user_id: str) -> list[dict]:
        return copy.deepcopy(self.state["roles"].get(user_id, []))

    # -- groups -----------------------------------------------------------------

    def list_groups(self, q: str | None = None) -> list[dict]:
        groups = self.state["groups"]
        if q:
            groups = [g for g in groups if g["profile"]["name"].lower().startswith(q.lower())]
        return copy.deepcopy(groups)

    def find_group(self, name: str) -> dict | None:
        return next((g for g in self.list_groups(q=name) if g["profile"]["name"] == name), None)

    def create_group(self, name: str, description: str = "") -> dict:
        self._write("create_group", name)
        group = {"id": _demo_id("00g", name), "type": "OKTA_GROUP",
                 "profile": {"name": name, "description": description}}
        self.state["groups"].append(group)
        self._save()
        return copy.deepcopy(group)

    def list_user_groups(self, user_id: str) -> list[dict]:
        self._user(user_id)
        result = []
        for group in self.state["groups"]:
            # Like real Okta, every user is implicitly in the BUILT_IN "Everyone" group.
            if group.get("type") == "BUILT_IN" or user_id in self.state["memberships"].get(group["id"], []):
                result.append(copy.deepcopy(group))
        return result

    def add_user_to_group(self, group_id: str, user_id: str) -> None:
        self._write("add_user_to_group", group_id, user_id)
        self._user(user_id)
        if self._group(group_id).get("type") == "BUILT_IN":
            raise OktaAPIError(403, "You do not have permission to perform the requested action", "E0000006")
        members = self.state["memberships"].setdefault(group_id, [])
        if user_id not in members:  # PUT is idempotent in the real API too
            members.append(user_id)
        self._save()

    def remove_user_from_group(self, group_id: str, user_id: str) -> None:
        self._write("remove_user_from_group", group_id, user_id)
        if self._group(group_id).get("type") == "BUILT_IN":
            raise OktaAPIError(403, "You do not have permission to perform the requested action", "E0000006")
        members = self.state["memberships"].get(group_id, [])
        if user_id in members:
            members.remove(user_id)
        self._save()

    # -- system log -------------------------------------------------------------

    def get_system_log(self, since: datetime | None = None, until: datetime | None = None,
                       filter_expr: str | None = None, limit: int = 1000) -> list[dict]:
        def published(event: dict) -> datetime:
            return datetime.fromisoformat(event["published"].replace("Z", "+00:00"))

        events = sorted(self.state["system_log"], key=published)
        if since:
            events = [e for e in events if published(e) >= since]
        if until:
            events = [e for e in events if published(e) <= until]
        return copy.deepcopy(events)


# ------------------------------------------------------------------------- factory


def is_demo_mode(flag: bool = False) -> bool:
    load_dotenv(ROOT / ".env")  # lets DEMO_MODE=1 live in .env too
    return flag or os.getenv("DEMO_MODE", "").strip().lower() in ("1", "true", "yes")


def get_client(demo: bool = False, allow_writes: bool = False) -> OktaClient | FixtureClient:
    """FixtureClient in demo mode (--demo or DEMO_MODE=1), otherwise the live client.

    allow_writes is only True for --apply runs; with OAuth it decides whether the access
    token carries the *.manage scopes at all.
    """
    if is_demo_mode(demo):
        # Persist demo changes so the next demo step sees them (e.g. JML apply -> access review).
        return FixtureClient(state_path=DEMO_STATE_PATH)
    return OktaClient(OktaConfig.from_env(), allow_writes=allow_writes)


def reset_demo_state(state_path: Path | None = None) -> None:
    """Forget demo changes so the next FixtureClient starts from the fixtures again."""
    state_path = state_path or DEMO_STATE_PATH
    if state_path.exists():
        state_path.unlink()


def utc_from_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def days_between(earlier: datetime, later: datetime) -> float:
    return (later - earlier) / timedelta(days=1)
