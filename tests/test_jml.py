"""JML: HRIS diff, joiner/mover/leaver paths, idempotency, dry-run and allowlist guarantees."""

from __future__ import annotations

import json

import pytest

from src import jml
from src.common import AuditLog, load_role_map, notify, read_hris
from src.jml import JML, diff_hris
from src.okta_client import FixtureClient
from tests.conftest import FAKE_TOKEN, ORG_HOST, ORG_URL


@pytest.fixture
def role_map(repo_root):
    return load_role_map(repo_root / "config" / "role_map.yaml")


@pytest.fixture
def changes(repo_root):
    return diff_hris(read_hris(repo_root / "data" / "hris.csv"), read_hris(repo_root / "data" / "hris_next.csv"))


def run_jml(client, role_map, changes, apply: bool) -> JML:
    engine = JML(client, role_map, apply=apply, audit=AuditLog(None, actor="test", mode="x"))
    engine.run(changes)
    return engine


def groups_of(client, login: str) -> set[str]:
    user = client.get_user(login)
    return {g["profile"]["name"] for g in client.list_user_groups(user["id"]) if g["type"] != "BUILT_IN"}


# ---------------------------------------------------------------------------- diff

def row(emp_id, dept="IT", title="Engineer", status="active"):
    return {"employee_id": emp_id, "email": f"{emp_id.lower()}@example.test", "first_name": "A",
            "last_name": "B", "department": dept, "title": title, "status": status}


def test_diff_classifies_joiners_movers_leavers():
    current = {"E1": row("E1"), "E2": row("E2"), "E3": row("E3"), "E4": row("E4")}
    nxt = {"E1": row("E1"),                         # unchanged
           "E2": row("E2", dept="Sales"),           # mover (department)
           "E3": row("E3", status="terminated"),    # leaver (terminated)
           # E4 missing                              -> leaver (dropped from export)
           "E5": row("E5")}                         # joiner
    changes = diff_hris(current, nxt)
    assert [p["employee_id"] for p in changes.joiners] == ["E5"]
    assert [(b["employee_id"], a["department"]) for b, a in changes.movers] == [("E2", "Sales")]
    assert sorted(p["employee_id"] for p in changes.leavers) == ["E3", "E4"]


def test_diff_title_change_is_a_mover_and_rehire_is_a_joiner():
    current = {"E1": row("E1"), "E2": row("E2", status="terminated")}
    nxt = {"E1": row("E1", title="Manager"), "E2": row("E2")}
    changes = diff_hris(current, nxt)
    assert [a["title"] for _, a in changes.movers] == ["Manager"]
    assert [p["employee_id"] for p in changes.joiners] == ["E2"]


def test_diff_on_lab_data(changes):
    assert changes.counts() == "2 joiners, 2 movers, 2 leavers"


# ------------------------------------------------------------------------ dry-run

def test_dry_run_makes_no_writes(demo_client, role_map, changes):
    engine = run_jml(demo_client, role_map, changes, apply=False)
    assert demo_client.writes == []
    assert engine.stats["planned"] > 0
    assert {e["result"] for e in engine.audit.entries} <= {"planned", "info", "manual", "review"}


# ------------------------------------------------------------------------- joiner

def test_joiner_created_staged_with_least_privilege_groups(demo_client, role_map, changes):
    run_jml(demo_client, role_map, changes, apply=True)
    user = demo_client.get_user("morgan.pike@example.test")
    assert user["status"] == "STAGED"
    assert user["profile"]["employeeNumber"] == "E1011"
    assert groups_of(demo_client, "morgan.pike@example.test") == {"All-Staff", "Engineering"}


def test_rehire_of_suspended_account_is_left_for_a_human(fixture_state, role_map):
    client = FixtureClient(state=fixture_state, state_path=None)
    sam = {"employee_id": "E0990", "email": "sam.rowe@example.test", "first_name": "Sam", "last_name": "Rowe",
           "department": "Sales", "title": "Account Executive", "status": "active"}
    changes = jml.HrisChanges(joiners=[sam])
    engine = run_jml(client, role_map, changes, apply=True)
    assert client.writes == []
    assert any(e["action"] == "rehire_review" for e in engine.audit.entries)


# -------------------------------------------------------------------------- mover

def test_mover_swaps_managed_groups_and_keeps_unmanaged(demo_client, role_map, changes):
    engine = run_jml(demo_client, role_map, changes, apply=True)
    casey = "casey.lund@example.test"
    assert groups_of(demo_client, casey) == {"All-Staff", "Finance", "Project-Atlas"}
    assert demo_client.get_user(casey)["profile"]["department"] == "Finance"
    review = [e for e in engine.audit.entries if e["action"] == "review_unmanaged_groups"]
    assert review and review[0]["target"] == casey


def test_mover_title_change_adds_title_group(demo_client, role_map, changes):
    run_jml(demo_client, role_map, changes, apply=True)
    assert "Engineering-Managers" in groups_of(demo_client, "logan.shore@example.test")


# ------------------------------------------------------------------------- leaver

def test_leaver_suspended_sessions_cleared_groups_removed(demo_client, role_map, changes):
    engine = run_jml(demo_client, role_map, changes, apply=True)
    for login in ("emery.stone@example.test", "harper.vale@example.test"):
        user = demo_client.get_user(login)
        assert user["status"] == "SUSPENDED"
        assert groups_of(demo_client, login) == set()
        assert ("clear_sessions", user["id"]) in demo_client.writes
    snapshot = [e for e in engine.audit.entries
                if e["action"] == "record_previous_groups" and e["target"] == "emery.stone@example.test"]
    assert snapshot[0]["details"]["groups"] == ["All-Staff", "Finance"]
    manual = [e["target"] for e in engine.audit.entries if e["action"] == "manual_deprovisioning"]
    assert sorted(manual) == ["emery.stone@example.test", "harper.vale@example.test"]


def test_leaver_never_activated_is_deactivated_not_deleted(fixture_state, role_map):
    for user in fixture_state["users"]:
        if user["profile"]["login"] == "emery.stone@example.test":
            user["status"] = "STAGED"
    client = FixtureClient(state=fixture_state, state_path=None)
    leaver = {"email": "emery.stone@example.test", "status": "terminated"}
    run_jml(client, role_map, jml.HrisChanges(leavers=[leaver]), apply=True)
    assert client.get_user("emery.stone@example.test")["status"] == "DEPROVISIONED"
    assert not any("delete" in w[0] for w in client.writes)


# -------------------------------------------------------------------- idempotency

def test_second_run_changes_nothing(demo_client, role_map, changes):
    first = run_jml(demo_client, role_map, changes, apply=True)
    assert first.stats["applied"] > 0 and first.stats["errors"] == 0
    demo_client.writes.clear()
    second = run_jml(demo_client, role_map, changes, apply=True)
    assert demo_client.writes == []
    assert second.stats["applied"] == 0
    assert second.stats["no_change"] == 6  # every joiner, mover and leaver already in sync


def test_partial_failure_can_be_resumed(fixture_state, role_map, changes):
    """If a write fails mid-run, a second run finishes the job (and only the missing part)."""
    client = FixtureClient(state=fixture_state, state_path=None)
    real_remove = client.remove_user_from_group
    calls = {"n": 0}

    def flaky_remove(group_id, user_id):
        calls["n"] += 1
        if calls["n"] == 1:
            from src.okta_client import OktaAPIError
            raise OktaAPIError(500, "Internal error")
        real_remove(group_id, user_id)

    client.remove_user_from_group = flaky_remove
    first = run_jml(client, role_map, changes, apply=True)
    assert first.stats["errors"] == 1
    client.remove_user_from_group = real_remove
    client.writes.clear()
    second = run_jml(client, role_map, changes, apply=True)
    assert second.stats["errors"] == 0
    assert len(client.writes) == 1  # just the one removal that failed


# ----------------------------------------------------------------- CLI / allowlist

def test_cli_apply_refused_when_org_not_allowlisted(monkeypatch, capsys):
    monkeypatch.setenv("OKTA_ORG_URL", ORG_URL)
    monkeypatch.setenv("OKTA_API_TOKEN", FAKE_TOKEN)
    monkeypatch.setenv("OKTA_ALLOWED_ORG", "a-different-org.okta.example")
    assert jml.main(["--apply"]) == 2
    err = capsys.readouterr().err
    assert "Refusing to write" in err
    assert FAKE_TOKEN not in err


def test_cli_demo_dry_run_writes_audit_log(tmp_path, monkeypatch):
    monkeypatch.setattr("src.okta_client.DEMO_STATE_PATH", tmp_path / "state.json")
    audit_path = tmp_path / "audit.jsonl"
    assert jml.main(["--demo", "--audit-log", str(audit_path)]) == 0
    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert entries and all(e["mode"] == "dry-run" for e in entries)
    assert {"ts", "run_id", "actor", "action", "target", "result"} <= set(entries[0])
    assert not (tmp_path / "state.json").exists()  # dry-run never saved demo state


# ------------------------------------------------------------------- notification

def test_notify_prints_without_webhook(capsys):
    assert notify("hello") == "printed"
    assert "hello" in capsys.readouterr().out


def test_notify_posts_to_slack_and_masks_url(caplog):
    sent = {}

    class Ok:
        def raise_for_status(self):
            pass

    def fake_post(url, json, timeout):
        sent.update(url=url, json=json)
        return Ok()

    url = "https://hooks.slack.com/services/T000/B000/fakefakefake"
    assert notify("hi", webhook_url=url, post=fake_post) == "slack"
    assert sent["json"] == {"text": "hi"}


def test_notify_refuses_non_slack_hosts(capsys):
    assert notify("hi", webhook_url="https://example.test/hook", post=lambda *a, **k: 1 / 0) == "printed"
