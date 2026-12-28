"""Seed the test org with groups and users from data/hris.csv and config/role_map.yaml.

Dry-run by default: it only prints what it WOULD do. Add --apply to make changes.
Idempotent: existing groups, users and memberships are left alone, so it's safe to
re-run. It only ever adds; removing access is JML's job (src/jml.py).

  python -m src.seed_users --demo            # offline, against demo fixtures
  python -m src.seed_users                   # live org, dry-run (read-only)
  python -m src.seed_users --apply           # live org, writes (allowlist-guarded)

New users are created STAGED (activate=false): no activation emails are sent, and in a
real company activation would happen on the start date.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.common import (OUT_DIR, AuditLog, OktaAPIError, add_common_args, banner, desired_groups,
                        load_role_map, managed_groups, open_client, read_hris, to_okta_profile)
from src.okta_client import ROOT, WriteNotAllowed, ConfigError


def seed(client, people: dict[str, dict], role_map: dict, *, apply: bool, audit: AuditLog) -> dict:
    counts = {"groups_created": 0, "users_created": 0, "memberships_added": 0,
              "groups_present": 0, "users_present": 0, "errors": 0}
    verb = "create" if apply else "would create"

    # 1. Groups. Remember name -> id; a group that only exists in the plan has id None.
    group_ids: dict[str, str | None] = {}
    for name in sorted(managed_groups(role_map)):
        group = client.find_group(name)
        if group:
            group_ids[name] = group["id"]
            counts["groups_present"] += 1
            continue
        print(f"  [{'+' if apply else 'plan'}] {verb} group {name}")
        if apply:
            group = client.create_group(name, role_map["group_descriptions"].get(name, ""))
            group_ids[name] = group["id"]
            audit.record("create_group", name, result="success", group_id=group["id"])
        else:
            group_ids[name] = None
            audit.record("create_group", name, result="planned")
        counts["groups_created"] += 1

    # 2. Users and their memberships (active HRIS rows only).
    for person in people.values():
        if person["status"] != "active":
            continue
        login = person["email"]
        try:
            user = client.get_user(login)
            if user:
                counts["users_present"] += 1
            else:
                print(f"  [{'+' if apply else 'plan'}] {verb} user {login} (STAGED)")
                if apply:
                    user = client.create_user(to_okta_profile(person), activate=False)
                    audit.record("create_user", login, result="success", user_id=user["id"], status="STAGED")
                else:
                    audit.record("create_user", login, result="planned")
                counts["users_created"] += 1

            wanted, warnings = desired_groups(person, role_map)
            for warning in warnings:
                print(f"  [!] {login}: {warning}")
                audit.record("rbac_warning", login, result="needs_review", warning=warning)
            current = {g["profile"]["name"] for g in client.list_user_groups(user["id"])} if user else set()
            for name in sorted(wanted - current):
                print(f"  [{'+' if apply else 'plan'}] {'add' if apply else 'would add'} {login} -> {name}")
                if apply:
                    client.add_user_to_group(group_ids[name], user["id"])
                    audit.record("add_to_group", login, result="success", group=name)
                else:
                    audit.record("add_to_group", login, result="planned", group=name)
                counts["memberships_added"] += 1
        except OktaAPIError as exc:
            # One bad user must not stop the whole run; record it and carry on.
            counts["errors"] += 1
            print(f"  [x] {login}: {exc}")
            audit.record("seed_user", login, result="error", error=str(exc))
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hris", type=Path, default=ROOT / "data" / "hris.csv")
    parser.add_argument("--role-map", type=Path, default=ROOT / "config" / "role_map.yaml")
    parser.add_argument("--audit-log", type=Path, default=OUT_DIR / "audit.jsonl")
    add_common_args(parser)
    args = parser.parse_args(argv)

    try:
        client = open_client(args)
    except (WriteNotAllowed, ConfigError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    people = read_hris(args.hris)
    role_map = load_role_map(args.role_map)
    mode = "applied" if args.apply else "dry-run"
    audit = AuditLog(args.audit_log, actor="corporate-identity-lab/seed_users", mode=mode)

    banner(f"SEED  {args.hris.name} -> {client.target_label}  [{'APPLY' if args.apply else 'DRY-RUN'}]")
    counts = seed(client, people, role_map, apply=args.apply, audit=audit)

    word = "" if args.apply else "would be "
    print(f"\n  groups: {counts['groups_present']} present, {counts['groups_created']} {word}created")
    print(f"  users : {counts['users_present']} present, {counts['users_created']} {word}created")
    print(f"  memberships {word}added: {counts['memberships_added']}   errors: {counts['errors']}")
    if not args.apply:
        print("\n  Dry-run: nothing was changed. Re-run with --apply to make these changes.")
    return 1 if counts["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
