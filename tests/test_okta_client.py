"""okta_client: allowlist guard, secret masking, pagination, rate limits, errors, fixture client."""

from __future__ import annotations

import logging

import pytest

from src import okta_client
from src.okta_client import (ConfigError, FixtureClient, OktaAPIError, OktaClient, OktaConfig,
                             SecretMaskingFilter, WriteNotAllowed, assert_org_allowed, mask_secrets,
                             register_secret)
from tests.conftest import FAKE_TOKEN, ORG_HOST, ORG_URL, make_response


# ------------------------------------------------------------------ allowlist guard

@pytest.mark.parametrize("allowed", [ORG_HOST, ORG_HOST.upper(), ORG_URL, ORG_URL + "/"])
def test_guard_accepts_exact_host(allowed):
    assert_org_allowed(ORG_URL, allowed)


@pytest.mark.parametrize("allowed", [
    "",                                  # not configured
    "other-org.okta.example",            # different org
    "okta.example",                      # parent domain (suffix match must not pass)
    "lab-test.okta.example.evil.test",   # lookalike
    "test.okta.example",                 # substring
])
def test_guard_rejects_anything_but_exact_host(allowed):
    with pytest.raises(WriteNotAllowed):
        assert_org_allowed(ORG_URL, allowed)


def test_write_methods_refuse_and_send_nothing_when_org_not_allowed(make_client):
    cfg = OktaConfig(org_url=ORG_URL, allowed_org="some-other-org.okta.example", token=FAKE_TOKEN)
    client, session = make_client(cfg=cfg)
    writes = [
        lambda: client.create_user({"login": "a@example.test"}),
        lambda: client.update_user_profile("00u1", {"title": "x"}),
        lambda: client.create_group("G"),
        lambda: client.add_user_to_group("00g1", "00u1"),
        lambda: client.remove_user_from_group("00g1", "00u1"),
        lambda: client.suspend_user("00u1"),
        lambda: client.deactivate_user("00u1"),
        lambda: client.clear_sessions("00u1"),
    ]
    for write in writes:
        with pytest.raises(WriteNotAllowed):
            write()
    assert session.calls == []  # refused before any HTTP request


def test_reads_still_work_when_org_not_allowed(make_client):
    cfg = OktaConfig(org_url=ORG_URL, allowed_org="", token=FAKE_TOKEN)
    client, session = make_client([make_response(200, [{"id": "00u1"}])], cfg=cfg)
    assert client.list_users() == [{"id": "00u1"}]


def test_there_is_no_delete_user_method():
    # Leavers are suspended/deactivated, never deleted. Keep it that way.
    assert not hasattr(OktaClient, "delete_user")
    assert not hasattr(FixtureClient, "delete_user")


# ------------------------------------------------------------------------ config

def test_config_repr_hides_token(config):
    assert FAKE_TOKEN not in repr(config)


def test_from_env_requires_all_settings(monkeypatch):
    monkeypatch.setenv("OKTA_ORG_URL", ORG_URL)
    with pytest.raises(ConfigError, match="OKTA_API_TOKEN"):
        OktaConfig.from_env(env_file=None)


def test_from_env_rejects_plain_http(monkeypatch):
    monkeypatch.setenv("OKTA_ORG_URL", "http://" + ORG_HOST)
    monkeypatch.setenv("OKTA_API_TOKEN", FAKE_TOKEN)
    monkeypatch.setenv("OKTA_ALLOWED_ORG", ORG_HOST)
    with pytest.raises(ConfigError, match="https"):
        OktaConfig.from_env(env_file=None)


# ------------------------------------------------------------------ secret masking

def test_mask_secrets_patterns():
    assert "abc123" not in mask_secrets("Authorization: SSWS abc123def456")
    assert "T000/B000/FAKEFAKE" not in mask_secrets("posting to https://hooks.slack.com/services/T000/B000/FAKEFAKE")
    assert "s3cr3t" not in mask_secrets('{"api_token": "s3cr3t"}')


def test_registered_secret_is_masked_everywhere():
    register_secret("very-specific-secret-value")
    assert mask_secrets("oops very-specific-secret-value leaked") == "oops **** leaked"


def test_logging_filter_masks_records(caplog):
    register_secret(FAKE_TOKEN)
    logger = logging.getLogger("okta_lab.test")
    caplog.handler.addFilter(SecretMaskingFilter())
    logger.warning("token is %s", FAKE_TOKEN)
    assert FAKE_TOKEN not in caplog.text
    assert "****" in caplog.text


def test_client_sends_ssws_header_per_request(make_client):
    client, session = make_client([make_response(200, [])])
    client.list_users()
    assert session.calls[0]["headers"]["Authorization"] == f"SSWS {FAKE_TOKEN}"
    assert "Authorization" not in session.headers  # never stored on the shared session


# --------------------------------------------------------------------- pagination

def test_pagination_follows_link_header(make_client):
    page1 = make_response(200, [{"id": "u1"}, {"id": "u2"}],
                          {"Link": f'<{ORG_URL}/api/v1/users?limit=2>; rel="self", '
                                   f'<{ORG_URL}/api/v1/users?after=u2&limit=2>; rel="next"'})
    page2 = make_response(200, [{"id": "u3"}], {"Link": f'<{ORG_URL}/api/v1/users?after=u2&limit=2>; rel="self"'})
    client, session = make_client([page1, page2])
    assert [u["id"] for u in client.list_users()] == ["u1", "u2", "u3"]
    assert session.calls[1]["url"] == f"{ORG_URL}/api/v1/users?after=u2&limit=2"
    assert session.calls[1]["params"] is None  # next link already carries the query


def test_pagination_refuses_to_follow_link_to_other_host(make_client):
    page1 = make_response(200, [{"id": "u1"}], {"Link": '<https://evil.example/api/v1/users?after=u1>; rel="next"'})
    client, session = make_client([page1])
    with pytest.raises(OktaAPIError, match="different host"):
        client.list_users()
    assert len(session.calls) == 1  # token never sent to evil.example


def test_system_log_query_is_bounded(make_client):
    from datetime import datetime, timezone
    client, session = make_client([make_response(200, [])])
    client.get_system_log(since=datetime(2026, 12, 1, tzinfo=timezone.utc))
    params = session.calls[0]["params"]
    assert params["since"] == "2026-12-01T00:00:00.000Z"
    assert "until" in params and params["sortOrder"] == "ASCENDING"


# ------------------------------------------------------------- rate limits / errors

def test_429_waits_until_rate_limit_reset_then_retries(make_client):
    now = 1_000_000.0
    limited = make_response(429, {"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit"},
                            {"X-Rate-Limit-Reset": str(int(now) + 7)})
    client, session = make_client([limited, make_response(200, [{"id": "u1"}])], now=now)
    assert client.list_users() == [{"id": "u1"}]
    assert client.sleeps == [8.0]  # reset - now + 1s skew allowance
    assert len(session.calls) == 2


def test_429_honours_retry_after_header(make_client):
    limited = make_response(429, {}, {"Retry-After": "3"})
    client, _ = make_client([limited, make_response(200, [])])
    client.list_users()
    assert client.sleeps == [3.0]


def test_429_wait_is_capped(make_client):
    limited = make_response(429, {}, {"X-Rate-Limit-Reset": str(1_000_000 + 99_999)})
    client, _ = make_client([limited, make_response(200, [])])
    client.list_users()
    assert client.sleeps == [okta_client.MAX_RETRY_WAIT_SECONDS]


def test_429_gives_up_after_max_retries(make_client):
    responses = [make_response(429, {"errorSummary": "API call exceeded rate limit"}, {"Retry-After": "1"})
                 for _ in range(10)]
    client, session = make_client(responses)
    with pytest.raises(OktaAPIError) as exc:
        client.list_users()
    assert exc.value.status == 429
    assert len(session.calls) == client.max_retries + 1


def test_post_is_not_retried_on_server_error(make_client):
    client, session = make_client([make_response(500, {"errorSummary": "boom"})])
    with pytest.raises(OktaAPIError):
        client.create_group("G")
    assert len(session.calls) == 1


def test_error_includes_okta_error_summary(make_client):
    body = {"errorCode": "E0000001", "errorSummary": "Api validation failed: login",
            "errorCauses": [{"errorSummary": "login: An object with this field already exists"}]}
    client, _ = make_client([make_response(400, body)])
    with pytest.raises(OktaAPIError) as exc:
        client.create_user({"login": "a@example.test"})
    assert exc.value.error_code == "E0000001"
    assert "already exists" in str(exc.value)
    assert FAKE_TOKEN not in str(exc.value)


def test_get_user_returns_none_on_404(make_client):
    client, session = make_client([make_response(404, {"errorCode": "E0000007", "errorSummary": "Not found"})])
    assert client.get_user("nobody@example.test") is None
    assert session.calls[0]["url"].endswith("/api/v1/users/nobody%40example.test")


def test_clear_sessions_revokes_oauth_tokens_by_default(make_client):
    client, session = make_client()
    client.clear_sessions("00u1")
    call = session.calls[0]
    assert call["method"] == "DELETE" and call["url"].endswith("/api/v1/users/00u1/sessions")
    assert call["params"] == {"oauthTokens": "true"}


def test_create_user_is_staged_by_default(make_client):
    client, session = make_client([make_response(200, {"id": "00unew"})])
    client.create_user({"login": "a@example.test"})
    assert session.calls[0]["params"] == {"activate": "false"}


# ------------------------------------------------------------------ fixture client

def test_fixture_client_loads_synthetic_org(demo_client):
    users = demo_client.list_users()
    assert users and all(u["profile"]["login"].endswith("@example.test") for u in users)
    assert demo_client.as_of is not None


def test_fixture_client_everyone_group_is_implicit(demo_client):
    user = demo_client.get_user("avery.quill@example.test")
    names = {g["profile"]["name"] for g in demo_client.list_user_groups(user["id"])}
    assert "Everyone" in names


def test_fixture_client_mimics_okta_suspend_rule(demo_client):
    user = demo_client.get_user("sam.rowe@example.test")  # already SUSPENDED
    with pytest.raises(OktaAPIError):
        demo_client.suspend_user(user["id"])


def test_fixture_client_persists_state(tmp_path, fixture_state):
    state_file = tmp_path / "state.json"
    first = FixtureClient(state=fixture_state, state_path=state_file)
    first.create_group("New-Group")
    second = FixtureClient(state_path=state_file)
    assert second.find_group("New-Group") is not None


def test_demo_mode_from_env(monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "1")
    assert isinstance(okta_client.get_client(), FixtureClient)
