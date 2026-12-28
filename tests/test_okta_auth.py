"""OAuth 2.0 service app auth (client credentials + private_key_jwt) and key generation."""

from __future__ import annotations

import json
import os
import stat

import jwt
import pytest
from jwt.algorithms import RSAAlgorithm

from src.okta_auth import (READ_SCOPES, WRITE_SCOPES, ApiTokenAuth, OktaAuthError, ServiceAppAuth,
                           build_auth, generate_keypair, jwk_thumbprint, load_private_key)
from src.okta_client import ConfigError, OktaClient, OktaConfig, mask_secrets
from tests.conftest import ORG_HOST, ORG_URL, FakeSession, make_response

TOKEN_URL = ORG_URL + "/oauth2/v1/token"


@pytest.fixture
def key_file(tmp_path):
    path = tmp_path / "private" / "key.jwk.json"
    public_jwk = generate_keypair(path)
    return path, public_jwk


def token_response(token="eyJ.fake.access", scope="okta.users.read", expires_in=3600):
    return make_response(200, {"token_type": "Bearer", "access_token": token, "expires_in": expires_in,
                               "scope": scope}, url=TOKEN_URL)


def make_auth(key_file, responses, scopes=None, now=1_700_000_000.0):
    path, _ = key_file
    key, kid = load_private_key(path)
    session = FakeSession(responses)
    clock = {"now": now}
    auth = ServiceAppAuth(ORG_URL, "0oa-test-client", key, kid, scopes or READ_SCOPES,
                          session=session, clock=lambda: clock["now"])
    return auth, session, clock


# ------------------------------------------------------------------------- keygen

def test_keygen_public_jwk_has_no_private_parts(key_file):
    path, public_jwk = key_file
    assert not {"d", "p", "q", "dp", "dq", "qi"} & set(public_jwk)
    assert public_jwk["kid"] == jwk_thumbprint(public_jwk)
    assert public_jwk["alg"] == "RS256" and public_jwk["use"] == "sig"
    assert "key_ops" not in public_jwk
    assert set(public_jwk) == {"kty", "n", "e", "kid", "use", "alg"}
    private = json.loads(path.read_text(encoding="utf-8"))
    assert "d" in private and private["kid"] == public_jwk["kid"]


@pytest.mark.skipif(os.name != "posix", reason="file mode bits only apply on macOS/Linux")
def test_keygen_private_key_is_owner_only(key_file):
    path, _ = key_file
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_keygen_refuses_to_overwrite(key_file):
    path, _ = key_file
    with pytest.raises(FileExistsError):
        generate_keypair(path)


def test_load_private_key_rejects_public_key(tmp_path, key_file):
    _, public_jwk = key_file
    public_file = tmp_path / "public.json"
    public_file.write_text(json.dumps(public_jwk), encoding="utf-8")
    with pytest.raises(ValueError, match="PUBLIC"):
        load_private_key(public_file)


# ------------------------------------------------------------- client assertion

def test_client_assertion_claims_and_signature(key_file):
    _, public_jwk = key_file
    auth, _, clock = make_auth(key_file, [])
    assertion = auth.client_assertion()
    assert jwt.get_unverified_header(assertion)["kid"] == public_jwk["kid"]
    # Signature + audience are verified; exp is checked by hand below (the test clock is fake).
    claims = jwt.decode(assertion, RSAAlgorithm.from_jwk(public_jwk), algorithms=["RS256"], audience=TOKEN_URL,
                        options={"verify_exp": False, "verify_iat": False})
    assert claims["iss"] == claims["sub"] == "0oa-test-client"
    assert claims["exp"] - claims["iat"] <= 3600  # Okta's maximum
    assert claims["jti"]
    assert auth.client_assertion() != assertion  # unique jti every time


def test_token_request_form(key_file):
    auth, session, _ = make_auth(key_file, [token_response()])
    assert auth.authorization() == "Bearer eyJ.fake.access"
    call = session.calls[0]
    assert call["method"] == "POST" and call["url"] == TOKEN_URL
    form = call["data"]
    assert form["grant_type"] == "client_credentials"
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert form["scope"] == " ".join(READ_SCOPES)
    assert "Authorization" not in call["headers"]  # the assertion is the credential


def test_access_token_is_cached_then_refreshed_before_expiry(key_file):
    auth, session, clock = make_auth(key_file, [token_response("t1"), token_response("t2")])
    assert auth.authorization() == "Bearer t1"
    clock["now"] += 3000
    assert auth.authorization() == "Bearer t1"  # still valid, no new request
    assert len(session.calls) == 1
    clock["now"] += 560  # within the 60s refresh margin
    assert auth.authorization() == "Bearer t2"
    assert len(session.calls) == 2


def test_access_token_and_assertion_are_masked(key_file):
    auth, session, _ = make_auth(key_file, [token_response("secret-access-token-xyz")])
    auth.authorization()
    assertion = session.calls[0]["data"]["client_assertion"]
    assert "secret-access-token-xyz" not in mask_secrets("Bearer secret-access-token-xyz")
    assert assertion not in mask_secrets(f"assertion={assertion}")


@pytest.mark.parametrize("error,description,expect", [
    ("invalid_scope", "The requested scope is invalid", "Okta API Scopes"),
    ("invalid_client", "The client_assertion signature is invalid.", "Public Keys"),
    ("invalid_dpop_proof", "The DPoP proof JWT header is missing.", "DPoP"),
    ("consent_required", "You are not allowed any of the requested scopes.", "Okta API Scopes"),
])
def test_token_errors_explain_the_fix(key_file, error, description, expect):
    auth, _, _ = make_auth(key_file, [make_response(400, {"error": error, "error_description": description},
                                                    url=TOKEN_URL)])
    with pytest.raises(OktaAuthError) as exc:
        auth.authorization()
    assert expect in str(exc.value)


# ------------------------------------------------------------------ with client

def oauth_config(key_path) -> OktaConfig:
    return OktaConfig(org_url=ORG_URL, allowed_org=ORG_HOST, client_id="0oa-test-client",
                      private_key_path=str(key_path))


def test_dry_run_client_requests_read_only_scopes(key_file):
    path, _ = key_file
    session = FakeSession([token_response(), make_response(200, [])])
    client = OktaClient(oauth_config(path), session=session)  # allow_writes defaults to False
    client.list_users()
    scopes = session.calls[0]["data"]["scope"].split()
    assert scopes == READ_SCOPES
    assert not set(WRITE_SCOPES) & set(scopes)
    assert session.calls[1]["headers"]["Authorization"] == "Bearer eyJ.fake.access"


def test_apply_client_requests_manage_scopes(key_file):
    path, _ = key_file
    auth = build_auth(oauth_config(path), allow_writes=True, session=FakeSession())
    assert set(WRITE_SCOPES) <= set(auth.scopes)


def test_client_refreshes_token_once_on_401(key_file):
    path, _ = key_file
    session = FakeSession([token_response("old"), make_response(401, {"errorCode": "E0000011"}),
                           token_response("new"), make_response(200, [{"id": "u1"}])])
    client = OktaClient(oauth_config(path), session=session, sleep=lambda s: None)
    assert client.list_users() == [{"id": "u1"}]
    assert session.calls[3]["headers"]["Authorization"] == "Bearer new"


def test_api_token_auth_still_supported(config):
    assert isinstance(build_auth(config, allow_writes=False), ApiTokenAuth)


def test_from_env_prefers_oauth_and_checks_key_file(monkeypatch, tmp_path):
    monkeypatch.setenv("OKTA_ORG_URL", ORG_URL)
    monkeypatch.setenv("OKTA_ALLOWED_ORG", ORG_HOST)
    monkeypatch.setenv("OKTA_CLIENT_ID", "0oa-test-client")
    monkeypatch.setenv("OKTA_PRIVATE_KEY_PATH", str(tmp_path / "missing.jwk.json"))
    with pytest.raises(ConfigError, match="keygen"):
        OktaConfig.from_env(env_file=None)
    generate_keypair(tmp_path / "missing.jwk.json")
    cfg = OktaConfig.from_env(env_file=None)
    assert cfg.auth_method == "oauth_service_app"
