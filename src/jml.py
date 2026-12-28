"""Joiner / Mover / Leaver automation: HRIS export diff -> Okta changes.

  python -m src.jml --demo                      # offline dry-run against fixtures
  python -m src.jml --demo --apply              # offline apply (changes out/demo_state.json)
  python -m src.jml                             # live org, dry-run (read-only)
  python -m src.jml --apply                     # live org, writes (allowlist-guarded)

How it works:
1. diff_hris() compares the current and the next HRIS export by employee_id
   and works out who joined, moved or left.
2. For each person, the Joiner/Mover/Leaver handler reads what Okta has NOW and only
   makes the changes that are still missing. That reconcile step is what makes the
   script idempotent: run it twice and the second run changes nothing. It also makes
   it safe to re-run after a partial failure.
3. Every planned or applied action is appended to a JSON Lines audit log.

Rules:
- Joiners get baseline + department (+ title) groups from role_map.yaml. Nothing else.
- Movers: add the new managed groups, remove the old managed ones. Groups outside the
  role map (manual exceptions) are left alone but flagged for review.
- Leavers: suspend (deactivate if never activated), clear sessions and OAuth tokens,
  remove from all groups (previous groups are recorded first so access can be restored
  if HR made a mistake), then flag the systems outside Okta for manual deprovisioning.
  Users are never deleted.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from src.common import (OUT_DIR, AuditLog, OktaAPIError, add_common_args, banner, desired_groups,
                        load_role_map, managed_groups, notify, open_client, read_hris, to_okta_profile)
from src.okta_client import ROOT, ConfigError, WriteNotAllowed

# Statuses that mean "already locked out": never re-activated automatically.
OFFBOARDED = {"SUSPENDED", "DEPROVISIONED"}


# -------------------------------------------------------------------------- diff


@dataclass
class HrisChanges:
    joiners: list[dict] = field(default_factory=list)
    movers: list[tuple[dict, dict]] = field(default_factory=list)  # (before, after)
    leavers: list[dict] = field(default_factory=list)

    def counts(self) -> str:
        return f"{len(self.joiners)} joiners, {len(self.movers)} movers, {len(self.leavers)} leavers"


def diff_hris(current: dict[str, dict], nxt: dict[str, dict]) -> HrisChanges:
    """Compare two HRIS snapshots keyed by employee_id (stable, unlike names or emails)."""
    changes = HrisChanges()
    for emp_id, after in sorted(nxt.items()):
        before = current.get(emp_id)
        was_active = before is not None and before["status"] != "terminated"
        if after["status"] == "terminated":
            if was_active:
                changes.leavers.append(after)
        elif not was_active:
            changes.joiners.append(after)  # new hire (or rehire)
        elif (before["department"], before["title"]) != (after["department"], after["title"]):
            changes.movers.append((before, after))
    for emp_id, before in sorted(current.items()):
        if emp_id not in nxt and before["status"] != "terminated":
            changes.leavers.append(before)  # dropped from the export = left
    return changes


# ------------------------------------------------------------------------ engine


class JML:
    def __init__(self, client, role_map: dict, *, apply: bool, audit: AuditLog):
        self.client = client
        self.role_map = role_map
        self.apply = apply
        self.audit = audit
        self.managed = managed_groups(role_map)
        self.groups = {g["profile"]["name"]: g for g in client.list_groups()}
        self.stats: Counter = Counter()
        self.manual_followups: list[str] = []

    # -- one write, planned or applied, always audited --------------------------

    def _do(self, action: str, target: str, fn: Callable[[], object] | None, **details) -> bool:
        shown = "  ".join(f"{k}={v}" for k, v in details.items() if not isinstance(v, (list, dict)))
        if not self.apply:
            self.audit.record(action, target, result="planned", **details)
            self.stats["planned"] += 1
            print(f"  [plan] {action:<18} {shown}")
            return True
        try:
            if fn is not None:
                fn()
        except OktaAPIError as exc:
            # Log and continue with the next step: one failure shouldn't stop the run,
            # and a re-run will pick up where this left off (idempotent).
            self.audit.record(action, target, result="error", error=str(exc), **details)
            self.stats["errors"] += 1
            print(f"  [x]    {action:<18} {shown}  ERROR: {exc.summary}")
            return False
        self.audit.record(action, target, result="success", **details)
        self.stats["applied"] += 1
        print(f"  [+]    {action:<18} {shown}")
        return True

    def _note(self, tag: str, action: str, target: str, message: str, **details) -> None:
        """Audit-only entry (no change to Okta): reviews, warnings, manual steps."""
        self.audit.record(action, target, result=tag, message=message, **details)
        print(f"  [{tag}] {message}")

    def _group_id(self, name: str, login: str) -> str | None:
        group = self.groups.get(name)
        if group is None:
            self._note("error", "missing_group", login, f"group '{name}' does not exist; run seed_users first")
            self.stats["errors"] += 1
            return None
        return group["id"]

    def _current_groups(self, user_id: str) -> dict[str, dict]:
        """Non-built-in groups only: everyone is in 'Everyone' and it can't be edited."""
        return {g["profile"]["name"]: g for g in self.client.list_user_groups(user_id)
                if g.get("type") != "BUILT_IN"}

    def _ensure_groups(self, login: str, user_id: str | None, add: set[str],
                       remove: dict[str, dict] | None = None) -> None:
        """Add the named groups; remove the given {name: group} memberships."""
        for name in sorted(add):
            group_id = self._group_id(name, login)
            if group_id is None:
                continue
            self._do("add_to_group", login,
                     (lambda g=group_id: self.client.add_user_to_group(g, user_id)) if user_id else None,
                     group=name)
        for name, group in sorted((remove or {}).items()):
            self._do("remove_from_group", login,
                     lambda g=group["id"]: self.client.remove_user_from_group(g, user_id), group=name)

    # -- joiner ----------------------------------------------------------------

    def joiner(self, person: dict) -> None:
        login = person["email"]
        print(f"\n-- JOINER  {login}  ({person['department']} / {person['title']})")
        wanted, warnings = desired_groups(person, self.role_map)
        for warning in warnings:
            self._note("review", "rbac_warning", login, warning)

        user = self.client.get_user(login)
        if user and user["status"] in OFFBOARDED:
            # A rehire: re-enabling a locked account is a human decision, not automation.
            self._note("manual", "rehire_review", login,
                       f"account exists with status {user['status']}: reactivate manually after review")
            self.manual_followups.append(login)
            return
        if user is None:
            created: dict = {}

            def create() -> None:
                created.update(self.client.create_user(to_okta_profile(person), activate=False))

            if not self._do("create_user", login, create, status="STAGED",
                            department=person["department"], title=person["title"]):
                return
            user_id = created.get("id")
            have: set[str] = set()
        else:
            user_id = user["id"]
            have = set(self._current_groups(user_id))
        missing = wanted - have
        if not missing and user is not None:
            print("  [ok]   already provisioned, no change")
            self.stats["no_change"] += 1
            return
        self._ensure_groups(login, user_id, missing)

    # -- mover -----------------------------------------------------------------

    def mover(self, before: dict, after: dict) -> None:
        login = after["email"]
        print(f"\n-- MOVER   {login}  {before['department']}/{before['title']} -> "
              f"{after['department']}/{after['title']}")
        user = self.client.get_user(login)
        if user is None or user["status"] in OFFBOARDED:
            status = user["status"] if user else "not found"
            self._note("review", "mover_skipped", login, f"user is {status} in Okta; nothing changed")
            return

        wanted, warnings = desired_groups(after, self.role_map)
        for warning in warnings:
            self._note("review", "rbac_warning", login, warning)
        current = self._current_groups(user["id"])
        current_managed = set(current) & self.managed
        add, remove = wanted - current_managed, current_managed - wanted

        profile_update = {k: after[k] for k in ("department", "title") if user["profile"].get(k) != after[k]}
        if not (add or remove or profile_update):
            print("  [ok]   already matches HRIS, no change")
            self.stats["no_change"] += 1
        else:
            if profile_update:
                self._do("update_profile", login,
                         lambda: self.client.update_user_profile(user["id"], profile_update), **profile_update)
            self._ensure_groups(login, user["id"], add, {name: current[name] for name in remove})

        unmanaged = sorted(set(current) - self.managed)
        if unmanaged:
            self._note("review", "review_unmanaged_groups", login,
                       f"keeps groups outside the role map: {', '.join(unmanaged)} (confirm with manager)",
                       groups=unmanaged)

    # -- leaver ----------------------------------------------------------------

    def leaver(self, person: dict) -> None:
        login = person["email"]
        why = "terminated in HRIS" if person["status"] == "terminated" else "missing from HRIS export"
        print(f"\n-- LEAVER  {login}  ({why})")
        user = self.client.get_user(login)
        if user is None:
            self._note("review", "leaver_not_found", login, "no Okta account found; nothing to do")
            return
        user_id = user["id"]
        groups = self._current_groups(user_id)
        if user["status"] in OFFBOARDED and not groups:
            print(f"  [ok]   already offboarded ({user['status']}, no groups), no change")
            self.stats["no_change"] += 1
            return

        # 1. Lock the account. Suspend is reversible; it only works on ACTIVE users,
        #    so never-activated (STAGED/PROVISIONED) or other states are deactivated.
        locked_now = False
        if user["status"] == "ACTIVE":
            locked_now = self._do("suspend_user", login, lambda: self.client.suspend_user(user_id))
        elif user["status"] not in OFFBOARDED:
            locked_now = self._do("deactivate_user", login, lambda: self.client.deactivate_user(user_id),
                                  previous_status=user["status"])

        # 2. Kill existing sessions and OAuth tokens: suspending stops NEW sign-ins,
        #    this ends the ones already in progress.
        if locked_now:
            self._do("clear_sessions", login, lambda: self.client.clear_sessions(user_id),
                     oauth_tokens=True)

        # 3. Record previous groups, then remove them (Everyone/BUILT_IN can't be removed).
        if groups:
            self._note("info", "record_previous_groups", login,
                       f"previous groups: {', '.join(sorted(groups))}", groups=sorted(groups))
            self._ensure_groups(login, user_id, set(), groups)

        # 4. Things Okta can't do in this lab: hand them to a human.
        items = self.role_map.get("outside_okta", [])
        if items:
            self.audit.record("manual_deprovisioning", login, result="manual", items=items)
            print(f"  [manual] {len(items)} offboarding steps outside Okta flagged for a human (listed below)")
            self.manual_followups.append(login)

    # -- run -------------------------------------------------------------------

    def run(self, changes: HrisChanges) -> Counter:
        for person in changes.joiners:
            self.joiner(person)
        for before, after in changes.movers:
            self.mover(before, after)
        for person in changes.leavers:
            self.leaver(person)
        return self.stats


def summary_message(engine: JML, changes: HrisChanges, target: str) -> str:
    s = engine.stats
    mode = "APPLIED" if engine.apply else "DRY-RUN"
    lines = [f"JML run {engine.audit.run_id} [{mode}] on {target}",
             f"HRIS diff: {changes.counts()}",
             f"Changes {'applied' if engine.apply else 'planned'}: {s['applied'] if engine.apply else s['planned']}"
             f", errors: {s['errors']}, already in sync: {s['no_change']}"]
    if engine.manual_followups:
        lines.append("Manual follow-up needed: " + ", ".join(sorted(set(engine.manual_followups))))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--current", type=Path, default=ROOT / "data" / "hris.csv")
    parser.add_argument("--next", dest="next_", type=Path, default=ROOT / "data" / "hris_next.csv")
    parser.add_argument("--role-map", type=Path, default=ROOT / "config" / "role_map.yaml")
    parser.add_argument("--audit-log", type=Path, default=OUT_DIR / "audit.jsonl")
    add_common_args(parser)
    args = parser.parse_args(argv)

    try:
        client = open_client(args)
    except (WriteNotAllowed, ConfigError) as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    changes = diff_hris(read_hris(args.current), read_hris(args.next_))
    audit = AuditLog(args.audit_log, actor="corporate-identity-lab/jml",
                     mode="applied" if args.apply else "dry-run")
    banner(f"JML  {args.current.name} -> {args.next_.name}  ->  {client.target_label}  "
           f"[{'APPLY' if args.apply else 'DRY-RUN'}]")
    print(f"HRIS diff: {changes.counts()}")

    engine = JML(client, load_role_map(args.role_map), apply=args.apply, audit=audit)
    try:
        engine.run(changes)
    except WriteNotAllowed as exc:  # client-level guard (defense in depth)
        print(f"[x] {exc}", file=sys.stderr)
        return 2

    message = summary_message(engine, changes, client.target_label)
    if engine.manual_followups and engine.role_map.get("outside_okta"):
        print("\nManual offboarding checklist (outside Okta) for: " + ", ".join(engine.manual_followups))
        for item in engine.role_map["outside_okta"]:
            print(f"  - [ ] {item}")
    shown_path = args.audit_log.relative_to(ROOT) if args.audit_log.is_relative_to(ROOT) else args.audit_log
    print(f"\nAudit log: {shown_path.as_posix()}  (run_id {audit.run_id})")
    if args.apply and engine.stats["applied"]:
        notify(message)
    else:
        print("\n[summary]\n" + message)
        if not args.apply:
            print("\nDry-run: nothing was changed. Re-run with --apply to make these changes.")
    return 1 if engine.stats["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
