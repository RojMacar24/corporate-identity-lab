"""Access review: who has access they shouldn't, or is missing a protection they should have.

Checks (one finding per user per check):
  no_mfa                 active user with no active MFA factor
  weak_mfa_only          active user whose only factors are SMS, voice, email or a security question
  admin_role             user holds an Okta admin role (each one should be confirmed as still needed)
  inactive               active user with no sign-in for N days (default 30)
  no_groups              user (not suspended) in no groups: drift, or access never provisioned
  suspended_with_groups  suspended user still holding group memberships

Writes out/access_review.csv (one row per finding) and out/access_review.md (summary, findings,
recommended actions). Read-only: it never changes anything, so there is no --apply flag.

Usage:
  python -m src.access_review --demo                  offline, against demo/fixtures
  python -m src.access_review                         live test org (read-only token scopes)
  python -m src.access_review --inactive-days 60
"""

from __future__ import annotations

import argparse
import csv
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.common import OUT_DIR, add_common_args, banner, display_login, open_client
from src.okta_client import ROOT, ConfigError, OktaAPIError, days_between, utc_from_iso

# Users who can sign in right now. STAGED/PROVISIONED users haven't activated yet, so they
# can't have enrolled MFA or signed in; flagging them would just be noise.
ACTIVE_STATUSES = {"ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY"}
# Factors that can be phished or SIM-swapped. Okta Verify and FIDO2/WebAuthn are stronger.
WEAK_FACTOR_TYPES = {"sms", "call", "email", "question"}
HIGH_RISK_ROLES = {"SUPER_ADMIN", "ORG_ADMIN"}
NEW_ROLE_DAYS = 7

# check -> (title, default severity, recommended action)
CHECKS: dict[str, tuple[str, str, str]] = {
    "no_mfa": (
        "Active users with no MFA factor", "high",
        "Require MFA enrollment at next sign-in (authentication policy), and confirm with the user "
        "that the missing factor is expected (for example, a help desk reset)."),
    "admin_role": (
        "Users with Okta admin roles", "medium",
        "Confirm every admin role with the person's manager and remove any that aren't needed. "
        "Admins should use phishing-resistant MFA. Prefer group-based or time-limited admin access."),
    "suspended_with_groups": (
        "Suspended users still in groups", "medium",
        "Record the memberships, then remove them (the JML leaver flow does both). "
        "Confirm with HR that the person has really left."),
    "inactive": (
        "Active users with no recent sign-in", "medium",
        "Ask the manager or HR whether the account is still needed. Suspend it if not, "
        "and check the HRIS for a missed leaver."),
    "no_groups": (
        "Users in no groups", "low",
        "Find out why: missed provisioning or drift. Re-run seed/JML to restore baseline access, "
        "or offboard the account if the person has left."),
    "weak_mfa_only": (
        "Users whose only MFA is SMS, voice, email or a security question", "low",
        "Enroll a stronger factor (Okta Verify, or FIDO2/WebAuthn for phishing resistance), "
        "then remove the weak one."),
}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class UserRecord:
    user: dict
    groups: list[str] = field(default_factory=list)   # non-BUILT_IN group names
    factors: list[dict] | None = None                   # None = couldn't be read
    roles: list[dict] | None = None


@dataclass
class Finding:
    check: str
    severity: str
    user: str
    status: str
    detail: str
    recommended_action: str


@dataclass
class Report:
    target: str
    as_of: datetime
    inactive_days: int
    users_reviewed: int
    findings: list[Finding]
    unavailable: dict[str, str]   # check -> why it couldn't run
    errors: list[str]


# ------------------------------------------------------------------------- collect


class Collector:
    """Reads everything the checks need. Degrades gracefully instead of failing the whole run.

    If an endpoint answers 401/403 (scope not granted, or a feature the free plan doesn't
    have), the matching checks are reported as "not available" and the rest still run.
    We stop calling that endpoint after the first 403, so we don't burn rate limit on it.
    """

    def __init__(self, client):
        self.client = client
        self.unavailable: dict[str, str] = {}
        self.errors: list[str] = []

    def _read(self, checks: list[str], login: str, fn, *args):
        if checks[0] in self.unavailable:
            return None
        try:
            return fn(*args)
        except OktaAPIError as exc:
            if exc.status in (401, 403):
                reason = f"HTTP {exc.status}: {exc.summary} (scope not granted, or not available on this plan)"
                for check in checks:
                    self.unavailable[check] = reason
            else:
                self.errors.append(f"{display_login(login)}: {fn.__name__} failed (HTTP {exc.status})")
            return None

    def collect(self) -> list[UserRecord]:
        records = []
        for user in self.client.list_users():
            login = user["profile"].get("login", user["id"])
            record = UserRecord(user=user)
            groups = self._read(["no_groups", "suspended_with_groups"], login,
                                self.client.list_user_groups, user["id"])
            record.groups = sorted(g["profile"]["name"] for g in (groups or []) if g.get("type") != "BUILT_IN")
            record.factors = self._read(["no_mfa", "weak_mfa_only"], login, self.client.list_factors, user["id"])
            record.roles = self._read(["admin_role"], login, self.client.list_admin_roles, user["id"])
            records.append(record)
        return records


# -------------------------------------------------------------------------- checks


def _finding(check: str, record: UserRecord, detail: str, severity: str | None = None) -> Finding:
    title, default_severity, action = CHECKS[check]
    return Finding(check=check, severity=severity or default_severity,
                   user=display_login(record.user["profile"].get("login", record.user["id"])),
                   status=record.user["status"], detail=detail, recommended_action=action)


def review(records: list[UserRecord], as_of: datetime, inactive_days: int = 30,
           unavailable: dict[str, str] | None = None) -> list[Finding]:
    """Pure function: records in, findings out (no API calls, easy to test)."""
    unavailable = unavailable or {}
    findings: list[Finding] = []
    for rec in records:
        status = rec.user["status"]
        is_active = status in ACTIVE_STATUSES

        if rec.factors is not None and is_active:
            active = [f for f in rec.factors if f.get("status") == "ACTIVE"]
            types = sorted({f.get("factorType", "?") for f in active})
            if not active and "no_mfa" not in unavailable:
                findings.append(_finding("no_mfa", rec, "no active MFA factor enrolled"))
            elif active and set(types) <= WEAK_FACTOR_TYPES and "weak_mfa_only" not in unavailable:
                findings.append(_finding("weak_mfa_only", rec, "only factor(s): " + ", ".join(types)))

        if rec.roles and "admin_role" not in unavailable:
            for role in rec.roles:
                created = role.get("created")
                detail = f"{role.get('label', role.get('type'))} ({role.get('type')})"
                if created:
                    age = days_between(utc_from_iso(created), as_of)
                    detail += f", assigned {created[:10]}"
                    if age <= NEW_ROLE_DAYS:
                        detail += f" (NEW: within {NEW_ROLE_DAYS} days)"
                severity = "high" if role.get("type") in HIGH_RISK_ROLES else "medium"
                findings.append(_finding("admin_role", rec, detail, severity))

        if is_active:
            last = rec.user.get("lastLogin")
            if last:
                idle = days_between(utc_from_iso(last), as_of)
                if idle > inactive_days:
                    findings.append(_finding("inactive", rec, f"last sign-in {last[:10]} ({int(idle)} days ago)"))
            else:
                since = rec.user.get("activated") or rec.user.get("created")
                if since and days_between(utc_from_iso(since), as_of) > inactive_days:
                    findings.append(_finding("inactive", rec, f"never signed in (activated {since[:10]})"))

        if status != "SUSPENDED" and not rec.groups and "no_groups" not in unavailable:
            findings.append(_finding("no_groups", rec, "member of no groups (besides Everyone)"))

        if status == "SUSPENDED" and rec.groups and "suspended_with_groups" not in unavailable:
            findings.append(_finding("suspended_with_groups", rec, "still in: " + ", ".join(rec.groups)))

    check_order = list(CHECKS)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], check_order.index(f.check), f.user))
    return findings


# ------------------------------------------------------------------------- reports


def write_csv(report: Report, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(Finding.__dataclass_fields__))
        writer.writeheader()
        for finding in report.findings:
            writer.writerow(asdict(finding))


def _by_check(report: Report) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in report.findings:
        grouped.setdefault(finding.check, []).append(finding)
    return grouped


def render_markdown(report: Report) -> str:
    grouped = _by_check(report)
    lines = [
        "# Okta access review",
        "",
        f"- Target: {report.target}",
        f"- Reference time: {report.as_of.strftime('%Y-%m-%d %H:%M UTC')}",
        f"- Users reviewed: {report.users_reviewed} (deprovisioned users are not listed by Okta)",
        f"- Inactivity threshold: {report.inactive_days} days",
        f"- Findings: {len(report.findings)}",
        "",
        "## Summary",
        "",
        "| Check | Severity | Findings |",
        "|---|---|---|",
    ]
    for check, (title, severity, _) in CHECKS.items():
        items = grouped.get(check, [])
        count = "not available" if check in report.unavailable else str(len(items))
        if items:  # show the worst severity actually found (e.g. a Super Admin is high)
            severity = min((f.severity for f in items), key=SEVERITY_ORDER.__getitem__)
        lines.append(f"| {title} | {severity} | {count} |")
    if report.unavailable:
        lines += ["", "**Checks that couldn't run:**", ""]
        lines += [f"- `{check}`: {reason}" for check, reason in report.unavailable.items()]
    if report.errors:
        lines += ["", "**Read errors (those users were partly skipped):**", ""]
        lines += [f"- {err}" for err in report.errors]

    lines += ["", "## Findings", ""]
    if not report.findings:
        lines.append("No findings.")
    for check, (title, _, _) in CHECKS.items():
        items = grouped.get(check)
        if not items:
            continue
        lines += [f"### {title} ({len(items)})", "", "| User | Status | Severity | Detail |", "|---|---|---|---|"]
        lines += [f"| {f.user} | {f.status} | {f.severity} | {f.detail} |" for f in items]
        lines.append("")

    lines += ["## Recommended actions", ""]
    step = 0
    for check, (title, _, action) in sorted(CHECKS.items(), key=lambda kv: SEVERITY_ORDER[kv[1][1]]):
        items = grouped.get(check)
        if not items:
            continue
        step += 1
        users = ", ".join(sorted({f.user for f in items}))
        lines.append(f"{step}. **{title}** ({users}): {action}")
    if step == 0:
        lines.append("Nothing to do.")
    lines += ["", "_Generated by corporate-identity-lab `src/access_review.py`. Read-only: no changes were made._", ""]
    return "\n".join(lines)


def print_summary(report: Report, csv_path: Path, md_path: Path) -> None:
    grouped = _by_check(report)
    print(f"Reference time: {report.as_of.strftime('%Y-%m-%d %H:%M UTC')}   users reviewed: "
          f"{report.users_reviewed}   inactive threshold: {report.inactive_days} days\n")
    for check, (title, _, _) in CHECKS.items():
        if check in report.unavailable:
            print(f"  [n/a]  {title}: {report.unavailable[check]}")
            continue
        items = grouped.get(check, [])
        print(f"  [{len(items)}]  {title}")
        for f in items:
            print(f"         - {f.severity.upper():<6} {f.user}: {f.detail}")
    for err in report.errors:
        print(f"  [!] {err}")

    def rel(p: Path) -> str:
        return p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else str(p)

    print(f"\nFindings: {len(report.findings)}   report: {rel(md_path)}   csv: {rel(csv_path)}")
    print("Read-only: nothing was changed.")


# ----------------------------------------------------------------------------- CLI


def run_review(client, inactive_days: int = 30, as_of: datetime | None = None) -> Report:
    # Demo fixtures are a snapshot in time, so "inactive for N days" is measured from the
    # snapshot's as_of date; live runs use the current time.
    as_of = as_of or getattr(client, "as_of", None) or datetime.now(timezone.utc)
    collector = Collector(client)
    records = collector.collect()
    findings = review(records, as_of, inactive_days, collector.unavailable)
    return Report(target=client.target_label, as_of=as_of, inactive_days=inactive_days,
                  users_reviewed=len(records), findings=findings,
                  unavailable=collector.unavailable, errors=collector.errors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inactive-days", type=int, default=30, help="flag active users idle longer than this")
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    add_common_args(parser, writes=False)
    args = parser.parse_args(argv)
    if args.inactive_days < 1:
        parser.error("--inactive-days must be at least 1")

    try:
        client = open_client(args)
    except ConfigError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    banner(f"ACCESS REVIEW  ->  {client.target_label}  [READ-ONLY]")
    report = run_review(client, args.inactive_days)
    csv_path = args.out_dir / "access_review.csv"
    md_path = args.out_dir / "access_review.md"
    write_csv(report, csv_path)
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print_summary(report, csv_path, md_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
