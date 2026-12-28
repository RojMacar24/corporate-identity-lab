"""Detections: true positives and near misses per rule, rule metadata, alert format, runner sources.

All events here are synthetic. Tests never read live data.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from src.detections import runner
from src.detections.base import SEVERITIES
from src.detections.rules import ALL_RULES, AdminRoleGranted, FailedSignInsThenSuccess, MfaResetThenAccess
from src.okta_client import load_fixture_state

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
_counter = 0


def ref(name: str, kind: str = "User") -> dict:
    if kind != "User":
        return {"id": f"00g-{name}", "type": kind, "displayName": name}
    return {"id": f"00u-{name}", "type": "User", "alternateId": f"{name}@example.test", "displayName": name}


def ev(minutes: float, event_type: str, actor: str, target: str | None = None, *, ok: bool = True,
       ip: str = "198.51.100.24", debug: dict | None = None, target_kind: str = "User") -> dict:
    global _counter
    _counter += 1
    return {
        "uuid": f"evt-{_counter}",
        "published": (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "eventType": event_type,
        "displayMessage": event_type,
        "actor": ref(actor),
        "target": [ref(target, target_kind)] if target else [],
        "outcome": {"result": "SUCCESS" if ok else "FAILURE", "reason": None if ok else "INVALID_CREDENTIALS"},
        "client": {"ipAddress": ip, "geographicalContext": {"city": "Testville", "country": "Testland"},
                   "userAgent": {"rawUserAgent": "test-agent"}},
        "debugContext": {"debugData": debug or {}},
    }


def sign_in(minutes, who, ok=True, ip="198.51.100.24", debug=None):
    return ev(minutes, "user.session.start", who, ok=ok, ip=ip, debug=debug)


# ------------------------------------------------------------------ rule metadata

def github_anchors(markdown: str) -> set[str]:
    anchors = set()
    for line in markdown.splitlines():
        if line.startswith("#"):
            text = line.lstrip("#").strip().lower()
            anchors.add(re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", text)))
    return anchors


@pytest.mark.parametrize("rule", ALL_RULES, ids=lambda r: r.id)
def test_rule_metadata_is_complete(rule, repo_root):
    assert rule.id and rule.name and rule.description and rule.false_positives and rule.event_types
    assert rule.severity in SEVERITIES
    assert rule.mitre and all(re.fullmatch(r"T\d{4}(\.\d{3})?", m.technique_id) for m in rule.mitre)
    assert all(m.url.startswith("https://attack.mitre.org/techniques/T") for m in rule.mitre)
    # The runbook link must point at a heading that really exists.
    runbook = (repo_root / "docs" / "ir_runbook.md").read_text(encoding="utf-8")
    assert rule.runbook_anchor in github_anchors(runbook)


def test_rule_ids_unique():
    assert len({r.id for r in ALL_RULES}) == len(ALL_RULES)


# ------------------------------------------------------------- rule 1: MFA reset

R1 = MfaResetThenAccess()


def test_r1_admin_reset_then_new_device_sign_in():
    events = [ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim"),
              sign_in(12, "victim", ip="203.0.113.77", debug={"behaviors": "{New Device=POSITIVE, New IP=NEGATIVE}"})]
    [alert] = R1.evaluate(events)
    assert alert["user"] == "victim@example.test" and alert["severity"] == "high"
    assert "helpdesk@example.test reset all MFA factors" in alert["summary"]
    assert "New Device=POSITIVE" in alert["summary"] and "New IP" not in alert["summary"]
    assert len(alert["evidence"]) == 2


@pytest.mark.parametrize("follow_up", ["user.mfa.factor.activate", "device.enrollment.create"])
def test_r1_self_removal_then_new_factor_or_device(follow_up):
    events = [ev(0, "user.mfa.factor.deactivate", "victim", "victim"), ev(5, follow_up, "victim", "victim")]
    [alert] = R1.evaluate(events)
    assert "the user themselves removed an MFA factor" in alert["summary"]


def test_r1_device_added_to_user_by_target():
    events = [ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim"), ev(3, "device.user.add", "system", "victim")]
    assert len(R1.evaluate(events)) == 1


@pytest.mark.parametrize("events", [
    pytest.param([ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim"), sign_in(31, "victim")], id="31-min-gap"),
    pytest.param([ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim"), sign_in(5, "someone-else")], id="other-user"),
    pytest.param([ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim"), sign_in(5, "victim", ok=False)],
                 id="failed-sign-in"),
    pytest.param([sign_in(0, "victim"), ev(5, "user.mfa.factor.reset_all", "helpdesk", "victim")], id="sign-in-before"),
    pytest.param([ev(0, "user.mfa.factor.reset_all", "helpdesk", "victim", ok=False), sign_in(5, "victim")],
                 id="reset-failed"),
])
def test_r1_near_misses(events):
    assert R1.evaluate(events) == []


def test_r1_several_removals_one_sign_in_alerts_once():
    events = [ev(0, "user.mfa.factor.deactivate", "helpdesk", "victim"),
              ev(1, "user.mfa.factor.deactivate", "helpdesk", "victim"), sign_in(10, "victim")]
    assert len(R1.evaluate(events)) == 1


# ------------------------------------------------------------- rule 2: admin role

R2 = AdminRoleGranted()


def test_r2_org_admin_is_high():
    events = [ev(0, "user.account.privilege.grant", "admin", "newadmin",
                 debug={"privilegeGranted": "Organization Administrator"})]
    [alert] = R2.evaluate(events)
    assert alert["severity"] == "high" and alert["user"] == "newadmin@example.test"
    assert "admin@example.test granted 'Organization Administrator'" in alert["summary"]


def test_r2_help_desk_is_medium():
    events = [ev(0, "user.account.privilege.grant", "admin", "helper",
                 debug={"privilegeGranted": "Help Desk Administrator"})]
    assert R2.evaluate(events)[0]["severity"] == "medium"


def test_r2_group_grant_and_custom_role():
    events = [ev(0, "group.privilege.grant", "admin", "IT-Admins", target_kind="UserGroup",
                 debug={"privilegeGranted": "Read-only Administrator"}),
              ev(1, "iam.resourceset.bindings.add", "admin", "custom-role-user")]
    alerts = R2.evaluate(events)
    assert [a["user"] for a in alerts] == ["IT-Admins", "custom-role-user@example.test"]


def test_r2_self_grant_is_high():
    [alert] = R2.evaluate([ev(0, "user.account.privilege.grant", "sneaky", "sneaky",
                              debug={"privilegeGranted": "Help Desk Administrator"})])
    assert alert["severity"] == "high" and "(self-granted)" in alert["summary"]


@pytest.mark.parametrize("events", [
    pytest.param([ev(0, "user.account.privilege.revoke", "admin", "former")], id="revoke"),
    pytest.param([ev(0, "user.account.privilege.grant", "admin", "x", ok=False)], id="failed-grant"),
])
def test_r2_near_misses(events):
    assert R2.evaluate(events) == []


# --------------------------------------------------------- rule 3: failures -> success

R3 = FailedSignInsThenSuccess()


@pytest.mark.parametrize("failures", [5, 6])
def test_r3_threshold_reached(failures):
    events = [sign_in(i, "victim", ok=False, ip="203.0.113.50") for i in range(failures)] + [sign_in(failures + 1, "victim", ip="203.0.113.50")]
    [alert] = R3.evaluate(events)
    assert f"{failures} failed sign-ins" in alert["summary"] and "203.0.113.50" in alert["summary"]
    assert len(alert["evidence"]) == failures + 1


@pytest.mark.parametrize("events", [
    pytest.param([sign_in(i, "victim", ok=False) for i in range(4)] + [sign_in(5, "victim")], id="only-4"),
    pytest.param([sign_in(i, "victim", ok=False) for i in range(5)] + [sign_in(16, "victim")], id="success-too-late"),
    pytest.param([sign_in(i, "victim", ok=False) for i in range(3)] + [sign_in(3, "victim")]
                 + [sign_in(4 + i, "victim", ok=False) for i in range(3)] + [sign_in(8, "victim")],
                 id="success-resets-count"),
    pytest.param([sign_in(i, f"user{i}", ok=False) for i in range(6)] + [sign_in(7, "user0")], id="different-users"),
    pytest.param([sign_in(i, "victim", ok=False) for i in range(8)], id="no-success"),
])
def test_r3_near_misses(events):
    assert R3.evaluate(events) == []


def test_r3_counts_only_failures_inside_window():
    # 3 old failures + 5 recent ones: alert lists only the 5 inside the 10-minute window.
    events = ([sign_in(i, "victim", ok=False) for i in range(3)]
              + [sign_in(20 + i, "victim", ok=False) for i in range(5)] + [sign_in(26, "victim")])
    [alert] = R3.evaluate(events)
    assert alert["summary"].startswith("5 failed sign-ins")


# ----------------------------------------------------------------- alerts + demo

def test_demo_fixtures_fire_exactly_the_true_positives():
    alerts = runner.run_rules(load_fixture_state()["system_log"])
    assert {(a["rule_id"], a["user"]) for a in alerts} == {
        ("okta-mfa-reset-then-access", "devon.park@example.test"),
        ("okta-admin-role-granted", "blake.marsh@example.test"),
        ("okta-failed-sign-ins-then-success", "casey.lund@example.test"),
    }


def test_alert_format_and_stable_ids():
    events = load_fixture_state()["system_log"]
    first, second = runner.run_rules(events), runner.run_rules(list(reversed(events)))
    assert [a["alert_id"] for a in first] == [a["alert_id"] for a in second]   # input order doesn't matter
    required = {"alert_id", "rule_id", "rule_name", "severity", "user", "summary", "first_seen", "last_seen",
                "mitre", "runbook", "false_positive_notes", "evidence", "generated_at"}
    for alert in first:
        assert required <= set(alert)
        json.dumps(alert)   # serialisable


def test_non_test_logins_masked_in_alerts():
    events = [ev(0, "user.account.privilege.grant", "x", "y", debug={"privilegeGranted": "Super Administrator"})]
    events[0]["actor"]["alternateId"] = "real.person@company.example.com"
    [alert] = R2.evaluate(events)
    assert "company" not in json.dumps(alert)


# ------------------------------------------------------------------------ runner

def test_runner_demo_writes_alert_file(tmp_path, capsys):
    out = tmp_path / "alerts.json"
    assert runner.main(["--demo", "--out", str(out)]) == 0
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 3
    assert "3 alert(s)" in capsys.readouterr().out


def test_runner_json_format_prints_only_json(tmp_path, capsys):
    assert runner.main(["--demo", "--format", "json", "--out", str(tmp_path / "a.json")]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3


@pytest.mark.parametrize("as_jsonl", [False, True])
def test_runner_file_source(tmp_path, as_jsonl):
    events = load_fixture_state()["system_log"]
    path = tmp_path / ("events.jsonl" if as_jsonl else "events.json")
    path.write_text("\n".join(json.dumps(e) for e in events) if as_jsonl else json.dumps(events), encoding="utf-8")
    out = tmp_path / "alerts.json"
    assert runner.main(["--source", "file", "--file", str(path), "--out", str(out)]) == 0
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 3


def test_runner_file_source_needs_file(capsys):
    assert runner.main(["--source", "file"]) == 2
    assert "--file" in capsys.readouterr().err


def test_runner_api_source_uses_bounded_filtered_query(monkeypatch, tmp_path):
    calls = {}

    class StubClient:
        target_label = "live org stub"

        def get_system_log(self, since, until, filter_expr):
            calls.update(since=since, until=until, filter_expr=filter_expr)
            return load_fixture_state()["system_log"]

    monkeypatch.setattr(runner, "open_client", lambda args: StubClient())
    out = tmp_path / "alerts.json"
    assert runner.main(["--source", "api", "--hours", "6", "--out", str(out)]) == 0
    assert calls["until"] - calls["since"] == timedelta(hours=6)          # always bounded
    for rule in ALL_RULES:
        for event_type in rule.event_types:
            assert f'eventType eq "{event_type}"' in calls["filter_expr"]
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 3


def test_list_rules(capsys):
    assert runner.main(["--list-rules"]) == 0
    assert [r["id"] for r in json.loads(capsys.readouterr().out)] == [r.id for r in ALL_RULES]
