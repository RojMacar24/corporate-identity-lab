"""Generate demo/fixtures/*.json: a synthetic Okta org for offline demo mode.

Run:  python demo/build_fixtures.py

Everything here is fake: people use @example.test addresses and IP addresses come from
the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
The output is deterministic, so regenerating gives byte-identical files.

The state is "the org as seeded from data/hris.csv, plus realistic drift":
  - jordan.reyes lost their group memberships (seed dry-run shows the fix; access review flags it)
  - sam.rowe is a former employee: SUSPENDED but still in groups
  - devon.park and logan.shore have no MFA factor; finley.hart hasn't signed in for 60 days
  - blake.marsh was just granted Org Admin; casey.lund has a manually granted, unmanaged group

System Log scenarios (as_of = 2026-12-15T12:00Z):
  TRUE POSITIVES
    R1 devon.park: help desk resets all MFA factors, new-device sign-in 12 minutes later
    R2 blake.marsh: granted Organization Administrator
    R3 casey.lund: 6 failed sign-ins from one IP, then a success, within 7 minutes
  NEAR MISSES (must NOT alert)
    R1 logan.shore: removes own factor, signs in 45 minutes later (outside 30 min window)
    R2 harper.vale: admin privilege REVOKED (not granted)
    R3 avery.quill: 4 failures then success (below threshold)
    R3 jordan.reyes: 5 failures, success 16 minutes after the last one (outside 10 min window)
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "fixtures"
AS_OF = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
NAMESPACE = uuid.UUID("6f1c0d3e-0000-4000-8000-0000000000ab")


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def ago(**kw) -> str:
    return iso(AS_OF - timedelta(**kw))


def at(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- people
# employee_id, first, last, department, title, status, lastLogin
PEOPLE = [
    ("E1001", "Avery", "Quill", "Engineering", "Software Engineer", "ACTIVE", "2026-12-15T08:03:00"),
    ("E1002", "Blake", "Marsh", "Engineering", "Engineering Manager", "ACTIVE", "2026-12-13T08:40:00"),
    ("E1003", "Casey", "Lund", "Sales", "Account Executive", "ACTIVE", "2026-12-14T22:08:00"),
    ("E1004", "Devon", "Park", "Sales", "Sales Manager", "ACTIVE", "2026-12-14T09:12:00"),
    ("E1005", "Emery", "Stone", "Finance", "Financial Analyst", "ACTIVE", "2026-12-12T09:15:00"),
    ("E1006", "Finley", "Hart", "Finance", "Finance Manager", "ACTIVE", "2026-10-16T10:00:00"),
    ("E1007", "Harper", "Vale", "People", "People Partner", "ACTIVE", "2026-12-10T14:20:00"),
    ("E1008", "Jordan", "Reyes", "IT", "IT Engineer", "ACTIVE", "2026-12-14T10:20:00"),
    ("E1009", "Kendall", "Frost", "IT", "IT Administrator", "ACTIVE", "2026-12-15T09:00:00"),
    ("E1010", "Logan", "Shore", "Engineering", "Software Engineer", "ACTIVE", "2026-12-13T15:45:00"),
    # Former employee: not in hris.csv any more, suspended, but group memberships were never cleaned up.
    ("E0990", "Sam", "Rowe", "Sales", "Account Executive", "SUSPENDED", "2026-10-31T17:30:00"),
]

GROUPS = {
    "Everyone": ("BUILT_IN", "All users in your organization"),
    "All-Staff": ("OKTA_GROUP", "Baseline access for every employee (lab)"),
    "Engineering": ("OKTA_GROUP", "Engineering department (lab)"),
    "Sales": ("OKTA_GROUP", "Sales department (lab)"),
    "Finance": ("OKTA_GROUP", "Finance department (lab)"),
    "People": ("OKTA_GROUP", "People / HR department (lab)"),
    "IT": ("OKTA_GROUP", "IT department (lab)"),
    "Engineering-Managers": ("OKTA_GROUP", "Engineering people managers (lab)"),
    "Finance-Approvers": ("OKTA_GROUP", "Can approve spend in finance apps (lab)"),
    # Not in role_map.yaml: a manually granted exception the automation must not touch for movers.
    "Project-Atlas": ("OKTA_GROUP", "Manually managed project group (lab)"),
}

TITLE_GROUPS = {"Engineering Manager": ["Engineering-Managers"], "Finance Manager": ["Finance-Approvers"]}


def login(first: str, last: str) -> str:
    return f"{first.lower()}.{last.lower()}@example.test"


def okta_id(prefix: str, seed: str) -> str:
    return prefix + uuid.uuid5(NAMESPACE, seed).hex[:17]


def user_ref(key: str) -> dict:
    first, last = key.split(".")
    return {"id": okta_id("00u", key), "type": "User",
            "alternateId": f"{key}@example.test", "displayName": f"{first.title()} {last.title()}"}


def build_users() -> list[dict]:
    users = []
    for emp_id, first, last, dept, title, status, last_login in PEOPLE:
        key = f"{first.lower()}.{last.lower()}"
        users.append({
            "id": okta_id("00u", key),
            "status": status,
            "created": "2026-01-05T09:00:00.000Z",
            "activated": "2026-01-05T09:05:00.000Z",
            "statusChanged": "2026-11-01T09:00:00.000Z" if status == "SUSPENDED" else "2026-01-05T09:05:00.000Z",
            "lastLogin": iso(at(last_login)),
            "profile": {"firstName": first, "lastName": last, "email": login(first, last),
                        "login": login(first, last), "department": dept, "title": title,
                        "employeeNumber": emp_id},
        })
    return users


def build_groups() -> list[dict]:
    return [{"id": okta_id("00g", name), "type": kind, "profile": {"name": name, "description": desc}}
            for name, (kind, desc) in GROUPS.items()]


def build_memberships() -> dict:
    members: dict[str, list[str]] = {okta_id("00g", n): [] for n, (kind, _) in GROUPS.items() if kind != "BUILT_IN"}

    def add(group: str, key: str) -> None:
        members[okta_id("00g", group)].append(okta_id("00u", key))

    for _, first, last, dept, title, _, _ in PEOPLE:
        key = f"{first.lower()}.{last.lower()}"
        if key == "jordan.reyes":
            continue  # drift: memberships lost
        add("All-Staff", key)
        add(dept, key)
        for extra in TITLE_GROUPS.get(title, []):
            add(extra, key)
    add("Project-Atlas", "casey.lund")
    return members


def factor(kind: str, key: str) -> dict:
    provider, factor_type = {"push": ("OKTA", "push"), "webauthn": ("FIDO", "webauthn"),
                             "sms": ("OKTA", "sms")}[kind]
    return {"id": okta_id("opf" if kind == "push" else "fwf", f"{key}-{kind}"), "factorType": factor_type,
            "provider": provider, "status": "ACTIVE", "created": "2026-01-05T09:10:00.000Z"}


def build_factors() -> dict:
    plan = {
        "avery.quill": ["push", "webauthn"], "blake.marsh": ["push"], "casey.lund": ["push"],
        "devon.park": [],                      # all factors reset (see System Log)
        "emery.stone": ["push"], "finley.hart": ["sms"], "harper.vale": ["push"],
        "jordan.reyes": ["webauthn"], "kendall.frost": ["webauthn", "push"],
        "logan.shore": [],                     # removed own factor (see System Log)
        "sam.rowe": ["push"],
    }
    return {okta_id("00u", key): [factor(k, key) for k in kinds] for key, kinds in plan.items()}


def role(role_type: str, label: str, key: str, created: str) -> dict:
    return {"id": okta_id("ra1", f"{key}-{role_type}"), "type": role_type, "label": label,
            "status": "ACTIVE", "assignmentType": "USER", "created": created}


def build_roles() -> dict:
    return {
        okta_id("00u", "kendall.frost"): [role("SUPER_ADMIN", "Super Administrator", "kendall.frost",
                                               "2026-01-05T10:00:00.000Z")],
        okta_id("00u", "jordan.reyes"): [role("HELP_DESK_ADMIN", "Help Desk Administrator", "jordan.reyes",
                                              "2026-02-01T10:00:00.000Z")],
        okta_id("00u", "blake.marsh"): [role("ORG_ADMIN", "Organization Administrator", "blake.marsh",
                                             "2026-12-14T16:30:00.000Z")],
    }


# ----------------------------------------------------------------------- system log

OFFICE = {"ip": "198.51.100.24", "geo": {"city": "Denver", "state": "Colorado", "country": "United States"},
          "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "os": "Windows 10", "browser": "CHROME"}
REMOTE = {"ip": "203.0.113.77", "geo": {"city": "Amsterdam", "state": "North Holland", "country": "Netherlands"},
          "ua": "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", "os": "Linux", "browser": "FIREFOX"}
SPRAY = {"ip": "203.0.113.50", "geo": {"city": "Frankfurt", "state": "Hesse", "country": "Germany"},
         "ua": "python-requests/2.32", "os": "Unknown", "browser": "UNKNOWN"}

_events: list[dict] = []


def event(ts: str, event_type: str, actor: str, display: str, *, target: str | None = None,
          outcome: str = "SUCCESS", reason: str | None = None, where: dict = OFFICE,
          debug: dict | None = None) -> None:
    _events.append({
        "uuid": str(uuid.uuid5(NAMESPACE, f"evt-{len(_events)}")),
        "published": iso(at(ts)),
        "eventType": event_type,
        "displayMessage": display,
        "severity": "INFO" if outcome == "SUCCESS" else "WARN",
        "actor": user_ref(actor),
        "client": {"ipAddress": where["ip"],
                   "userAgent": {"rawUserAgent": where["ua"], "os": where["os"], "browser": where["browser"]},
                   "geographicalContext": where["geo"]},
        "outcome": {"result": outcome, "reason": reason},
        "target": [user_ref(target)] if target else [],
        "debugContext": {"debugData": debug or {}},
    })


def sign_in(ts: str, who: str, ok: bool = True, where: dict = OFFICE, behaviors: str | None = None) -> None:
    event(ts, "user.session.start", who, "User login to Okta",
          outcome="SUCCESS" if ok else "FAILURE", reason=None if ok else "INVALID_CREDENTIALS",
          where=where, debug={"behaviors": behaviors} if behaviors else None)


def build_system_log() -> list[dict]:
    _events.clear()
    # Background noise: ordinary sign-ins.
    sign_in("2026-12-12T09:15:00", "emery.stone")
    sign_in("2026-12-13T08:40:00", "blake.marsh")
    sign_in("2026-12-15T09:00:00", "kendall.frost")

    # R2 near-miss: privilege REVOKED, not granted.
    event("2026-12-12T11:00:00", "user.account.privilege.revoke", "kendall.frost",
          "User's admin privilege revoked", target="harper.vale")

    # R1 near-miss: user removes own factor, signs in 45 minutes later.
    event("2026-12-13T15:00:00", "user.mfa.factor.deactivate", "logan.shore",
          "Reset factor for user", target="logan.shore", debug={"factor": "OKTA_VERIFY_PUSH"})
    sign_in("2026-12-13T15:45:00", "logan.shore")

    # R1 TRUE POSITIVE: help desk resets all factors, then a new-device sign-in 12 minutes later.
    event("2026-12-14T09:00:00", "user.mfa.factor.reset_all", "jordan.reyes",
          "Reset all factors for user", target="devon.park")
    sign_in("2026-12-14T09:12:00", "devon.park", where=REMOTE,
            behaviors="{New Geo-Location=POSITIVE, New Device=POSITIVE, New IP=POSITIVE, "
                      "New State=POSITIVE, New Country=POSITIVE, Velocity=POSITIVE}")

    # R3 near-miss: 5 failures, success 16 minutes after the last failure.
    for minute in range(5):
        sign_in(f"2026-12-14T10:0{minute}:00", "jordan.reyes", ok=False)
    sign_in("2026-12-14T10:20:00", "jordan.reyes")

    # R2 TRUE POSITIVE: new admin role assignment.
    event("2026-12-14T16:30:00", "user.account.privilege.grant", "kendall.frost",
          "Grant user privilege", target="blake.marsh",
          debug={"privilegeGranted": "Organization Administrator"})

    # R3 TRUE POSITIVE: 6 failures from one IP, then a success, inside 7 minutes.
    for minute in range(1, 7):
        sign_in(f"2026-12-14T22:0{minute}:00", "casey.lund", ok=False, where=SPRAY)
    sign_in("2026-12-14T22:08:00", "casey.lund", where=SPRAY)

    # R3 near-miss: only 4 failures before the success.
    for second in ("07:58:00", "07:58:30", "07:59:00", "07:59:30"):
        sign_in(f"2026-12-15T{second}", "avery.quill", ok=False)
    sign_in("2026-12-15T08:03:00", "avery.quill")
    return list(_events)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {
        "meta.json": {"as_of": iso(AS_OF),
                      "description": "Synthetic Okta org for offline demo mode. All people, emails and "
                                     "IP addresses are fake (example.test, RFC 5737 ranges).",
                      "generated_by": "demo/build_fixtures.py"},
        "users.json": build_users(),
        "groups.json": build_groups(),
        "memberships.json": build_memberships(),
        "factors.json": build_factors(),
        "roles.json": build_roles(),
        "system_log.json": build_system_log(),
    }
    for name, data in files.items():
        (OUT / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"wrote demo/fixtures/{name}")


if __name__ == "__main__":
    main()
