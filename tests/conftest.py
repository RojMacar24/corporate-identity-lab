"""Shared test fixtures.

Tests never touch a real Okta org: the autouse fixture below makes any real HTTP call
fail loudly, and Okta settings are wiped from the environment for every test.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from src.okta_client import FixtureClient, OktaClient, OktaConfig, load_fixture_state

ORG_URL = "https://lab-test.okta.example"
ORG_HOST = "lab-test.okta.example"
FAKE_TOKEN = "00FAKE-token-for-tests-only-abc123"


@pytest.fixture(autouse=True)
def no_network_and_clean_env(monkeypatch, tmp_path):
    # Demo state goes to a temp dir, never the real out/ folder.
    monkeypatch.setattr("src.okta_client.DEMO_STATE_PATH", tmp_path / "demo_state.json")

    def blocked(*args, **kwargs):
        raise RuntimeError("Real network access is disabled in tests")

    monkeypatch.setattr(requests.sessions.Session, "request", blocked)
    monkeypatch.setattr(requests, "post", blocked)
    # Never read the developer's real .env during tests.
    monkeypatch.setattr("src.okta_client.load_dotenv", lambda *a, **k: False)
    for name in ("OKTA_ORG_URL", "OKTA_API_TOKEN", "OKTA_ALLOWED_ORG", "SLACK_WEBHOOK_URL", "DEMO_MODE"):
        monkeypatch.delenv(name, raising=False)


def make_response(status: int = 200, body=None, headers: dict | None = None,
                  url: str = ORG_URL + "/api/v1/users") -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp._content = json.dumps(body if body is not None else []).encode()
    resp.headers = CaseInsensitiveDict(headers or {})
    resp.url = url
    resp.reason = "OK" if status < 400 else "Error"
    return resp


class FakeSession:
    """Stands in for requests.Session: returns queued responses and records every call."""

    def __init__(self, responses: list[requests.Response] | None = None):
        self.headers: dict = {}
        self.responses = list(responses or [])
        self.calls: list[dict] = []

    def request(self, method, url, params=None, json=None, timeout=None, headers=None, data=None):
        self.calls.append({"method": method, "url": url, "params": params, "json": json,
                           "headers": dict(headers or {}), "data": data})
        if not self.responses:
            return make_response(200, {})
        return self.responses.pop(0)


@pytest.fixture
def config() -> OktaConfig:
    return OktaConfig(org_url=ORG_URL, allowed_org=ORG_HOST, token=FAKE_TOKEN)


@pytest.fixture
def make_client(config):
    """Build an OktaClient over a FakeSession; sleeps are recorded instead of waited."""

    def build(responses=None, cfg: OktaConfig | None = None, now: float = 1_000_000.0):
        session = FakeSession(responses)
        sleeps: list[float] = []
        client = OktaClient(cfg or config, session=session, sleep=sleeps.append, clock=lambda: now)
        client.sleeps = sleeps
        return client, session

    return build


@pytest.fixture
def fixture_state() -> dict:
    return load_fixture_state()


@pytest.fixture
def demo_client(fixture_state) -> FixtureClient:
    """In-memory FixtureClient (never writes out/demo_state.json)."""
    return FixtureClient(state=fixture_state, state_path=None)


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent
