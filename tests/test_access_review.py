"""Access review: every check against the demo org, graceful degradation, masking, report files."""

from __future__ import annotations

import csv
from datetime import datetime, timezone

import pytest

from src import access_review
from src.access_review import UserRecord, review, run_review
from src.common import AuditLog, display_login, load_role_map, read_hris
from src.jml import JML, diff_hris
from src.okta_client import OktaAPIError

AS_OF = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def by_check(report) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for f in report.findings:
        result.setdefault(f.check, set()).add(f.user.split("@")[0])
    return result


def test_demo_org_findings(demo_client):
    report = run_review(demo_client, inactive_days=30)
    assert report.as_of == AS_OF  # demo uses the fixture snapshot time, not "now"
    assert report.users_reviewed == 11
    assert by_check(report) == {
        "no_mfa": {"devon.park", "logan.shore"},
        "weak_mfa_only": {"finley.hart"},
        "admin_role": {"kendall.frost", "jordan.reyes", "blake.marsh"},
        "inactive": {"finley.hart"},
        "no_groups": {"jordan.reyes"},
        "suspended_with_groups": {"sam.rowe"},
    }
    assert report.unavailable == {} and report.errors == []


def test_review_makes_no_writes(demo_client):
    run_review(demo_client)
    assert demo_client.writes == []


def test_admin_role_severity_and_new_flag(demo_client):
    report = run_review(demo_client)
    admins = {f.user.split("@")[0]: f for f in report.findings if f.check == "admin_role"}
    assert admins["kendall.frost"].severity == "high"        # SUPER_ADMIN
    assert admins["jordan.reyes"].severity == "medium"       # help desk
    assert "NEW" in admins["blake.marsh"].detail             # granted the day before as_of
    assert "NEW" not in admins["kendall.frost"].detail


def test_inactive_threshold_is_configurable(demo_client):
    assert "inactive" not in by_check(run_review(demo_client, inactive_days=90))


def test_findings_sorted_high_first(demo_client):
    severities = [f.severity for f in run_review(demo_client).findings]
    order = {"high": 0, "medium": 1, "low": 2}
    assert severities == sorted(severities, key=order.__getitem__)


def test_after_jml_leavers_are_clean_and_joiners_not_flagged(demo_client, repo_root):
    # Leavers get suspended AND removed from groups, so they must not show up as
    # "suspended with groups". STAGED joiners can't have MFA or sign-ins yet: not flagged.
    changes = diff_hris(read_hris(repo_root / "data" / "hris.csv"), read_hris(repo_root / "data" / "hris_next.csv"))
    JML(demo_client, load_role_map(repo_root / "config" / "role_map.yaml"), apply=True,
        audit=AuditLog(None, actor="test", mode="applied")).run(changes)
    found = by_check(run_review(demo_client))
    assert found["suspended_with_groups"] == {"sam.rowe"}          # pre-existing drift only
    flagged = set().union(*found.values())
    assert not {"emery.stone", "harper.vale", "morgan.pike", "quinn.ash"} & flagged


def test_staged_user_not_flagged_for_mfa_or_inactivity():
    rec = UserRecord(user={"id": "00u1", "status": "STAGED", "lastLogin": None, "created": "2026-01-01T00:00:00.000Z",
                           "profile": {"login": "new.hire@example.test"}},
                     groups=["All-Staff"], factors=[], roles=[])
    assert review([rec], AS_OF) == []


def test_never_signed_in_counts_as_inactive():
    rec = UserRecord(user={"id": "00u1", "status": "ACTIVE", "lastLogin": None,
                           "activated": "2026-09-01T00:00:00.000Z", "profile": {"login": "a.b@example.test"}},
                     groups=["All-Staff"], factors=[{"factorType": "push", "status": "ACTIVE"}], roles=[])
    [finding] = review([rec], AS_OF)
    assert finding.check == "inactive" and "never signed in" in finding.detail


def test_pending_factor_does_not_count_as_mfa():
    rec = UserRecord(user={"id": "00u1", "status": "ACTIVE", "lastLogin": "2026-12-15T08:00:00.000Z",
                           "profile": {"login": "a.b@example.test"}},
                     groups=["All-Staff"], factors=[{"factorType": "push", "status": "PENDING_ACTIVATION"}], roles=[])
    assert [f.check for f in review([rec], AS_OF)] == ["no_mfa"]


def test_roles_forbidden_degrades_gracefully(demo_client):
    calls = []

    def forbidden(user_id):
        calls.append(user_id)
        raise OktaAPIError(403, "You do not have permission to perform the requested action", "E0000006")

    demo_client.list_admin_roles = forbidden
    report = run_review(demo_client)
    assert "admin_role" in report.unavailable and "403" in report.unavailable["admin_role"]
    assert "admin_role" not in by_check(report)
    assert "no_mfa" in by_check(report)        # other checks still ran
    assert len(calls) == 1                       # stopped asking after the first 403


def test_other_api_errors_are_reported_per_user(demo_client):
    original = demo_client.list_factors

    def flaky(user_id):
        if user_id == demo_client.get_user("devon.park@example.test")["id"]:
            raise OktaAPIError(500, "Internal error", "E0000009")
        return original(user_id)

    demo_client.list_factors = flaky
    report = run_review(demo_client)
    assert report.errors == ["devon.park@example.test: flaky failed (HTTP 500)"]
    assert by_check(report)["no_mfa"] == {"logan.shore"}   # unknown factors -> not guessed as "no MFA"


def test_non_test_logins_are_masked():
    assert display_login("casey.lund@example.test") == "casey.lund@example.test"
    masked = display_login("Real.Admin@Company.example.com")
    assert masked.startswith("non-test-account-") and "company" not in masked.lower()
    assert masked == display_login("real.admin@company.example.com")   # stable, so rows can be correlated

    rec = UserRecord(user={"id": "00u1", "status": "ACTIVE", "lastLogin": "2026-12-15T08:00:00.000Z",
                           "profile": {"login": "real.admin@company.example.com"}},
                     groups=[], factors=[{"factorType": "push", "status": "ACTIVE"}],
                     roles=[{"type": "SUPER_ADMIN", "label": "Super Administrator"}])
    assert all("company" not in f.user for f in review([rec], AS_OF))


def test_cli_writes_csv_and_markdown(tmp_path, capsys):
    assert access_review.main(["--demo", "--out-dir", str(tmp_path)]) == 0
    rows = list(csv.DictReader((tmp_path / "access_review.csv").read_text(encoding="utf-8").splitlines()))
    assert len(rows) == 9 and set(rows[0]) == {"check", "severity", "user", "status", "detail", "recommended_action"}
    md = (tmp_path / "access_review.md").read_text(encoding="utf-8")
    assert "## Recommended actions" in md and "sam.rowe@example.test" in md
    assert "Read-only: nothing was changed." in capsys.readouterr().out


def test_cli_rejects_bad_threshold():
    with pytest.raises(SystemExit):
        access_review.main(["--demo", "--inactive-days", "0"])
