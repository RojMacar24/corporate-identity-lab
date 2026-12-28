"""seed_users + HRIS/role-map helpers."""

from __future__ import annotations

import pytest

from src.common import AuditLog, desired_groups, load_role_map, managed_groups, read_hris
from src.seed_users import seed


@pytest.fixture
def role_map(repo_root):
    return load_role_map(repo_root / "config" / "role_map.yaml")


@pytest.fixture
def people(repo_root):
    return read_hris(repo_root / "data" / "hris.csv")


def test_hris_rejects_real_looking_emails(tmp_path):
    csv_file = tmp_path / "hris.csv"
    csv_file.write_text("employee_id,first_name,last_name,email,department,title,status\n"
                        "E1,Real,Person,real.person@company.example.com,IT,Engineer,active\n", encoding="utf-8")
    with pytest.raises(ValueError, match="example.test"):
        read_hris(csv_file)


def test_hris_rejects_duplicate_ids(tmp_path):
    csv_file = tmp_path / "hris.csv"
    row = "E1,A,B,a.b@example.test,IT,Engineer,active\n"
    csv_file.write_text("employee_id,first_name,last_name,email,department,title,status\n" + row + row,
                        encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        read_hris(csv_file)


def test_desired_groups_least_privilege(role_map):
    groups, warnings = desired_groups({"department": "Finance", "title": "Finance Manager"}, role_map)
    assert groups == {"All-Staff", "Finance", "Finance-Approvers"}
    assert warnings == []


def test_unknown_department_fails_closed(role_map):
    groups, warnings = desired_groups({"department": "Legal", "title": "Counsel"}, role_map)
    assert groups == {"All-Staff"}
    assert warnings and "unknown department" in warnings[0]


def test_managed_groups(role_map):
    assert {"All-Staff", "Engineering", "Sales", "Finance", "People", "IT"} <= managed_groups(role_map)
    assert "Project-Atlas" not in managed_groups(role_map)


def test_seed_dry_run_changes_nothing(demo_client, people, role_map):
    audit = AuditLog(None, actor="test", mode="dry-run")
    counts = seed(demo_client, people, role_map, apply=False, audit=audit)
    assert demo_client.writes == []
    # Fixture drift: jordan.reyes lost All-Staff + IT.
    assert counts["memberships_added"] == 2
    assert counts["users_created"] == 0
    assert all(e["result"] == "planned" for e in audit.entries)


def test_seed_apply_is_idempotent(demo_client, people, role_map):
    seed(demo_client, people, role_map, apply=True, audit=AuditLog(None, actor="test", mode="applied"))
    assert len(demo_client.writes) == 2
    demo_client.writes.clear()
    second = seed(demo_client, people, role_map, apply=True, audit=AuditLog(None, actor="test", mode="applied"))
    assert demo_client.writes == []
    assert second["memberships_added"] == second["users_created"] == second["groups_created"] == 0


def test_seed_creates_missing_users_staged(fixture_state, people, role_map):
    from src.okta_client import FixtureClient
    fixture_state["users"] = [u for u in fixture_state["users"]
                              if u["profile"]["login"] != "avery.quill@example.test"]
    client = FixtureClient(state=fixture_state, state_path=None)
    seed(client, people, role_map, apply=True, audit=AuditLog(None, actor="test", mode="applied"))
    assert client.get_user("avery.quill@example.test")["status"] == "STAGED"
