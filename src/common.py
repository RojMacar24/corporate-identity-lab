"""Shared helpers: RBAC role map, HRIS CSV parsing, audit log, notifications, CLI plumbing."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import yaml

from src.okta_client import (ROOT, OktaAPIError, OktaClient, FixtureClient, assert_org_allowed,
                             get_client, register_secret, setup_logging)

OUT_DIR = ROOT / "out"
ROLE_MAP_PATH = ROOT / "config" / "role_map.yaml"
FAKE_EMAIL_DOMAIN = "@example.test"

log = logging.getLogger("okta_lab")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------ role map


def load_role_map(path: Path = ROLE_MAP_PATH) -> dict:
    # safe_load: plain data only, never constructs Python objects from the YAML.
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    for key in ("baseline_groups", "departments"):
        if key not in data:
            raise ValueError(f"{path}: missing required key '{key}'")
    data.setdefault("title_groups", {})
    data.setdefault("group_descriptions", {})
    data.setdefault("outside_okta", [])
    return data


def managed_groups(role_map: dict) -> set[str]:
    """Every group the automation is allowed to add or remove."""
    groups = set(role_map["baseline_groups"])
    for names in list(role_map["departments"].values()) + list(role_map["title_groups"].values()):
        groups.update(names)
    return groups


def desired_groups(person: dict, role_map: dict) -> tuple[set[str], list[str]]:
    """Groups this person should have, plus warnings.

    Fails closed: an unknown department gets baseline access only (and a warning),
    never a guess.
    """
    groups = set(role_map["baseline_groups"])
    warnings = []
    dept = person.get("department", "")
    if dept in role_map["departments"]:
        groups.update(role_map["departments"][dept])
    else:
        warnings.append(f"unknown department '{dept}': baseline access only, needs review")
    groups.update(role_map["title_groups"].get(person.get("title", ""), []))
    return groups, warnings


# ---------------------------------------------------------------------------- HRIS

HRIS_COLUMNS = ["employee_id", "first_name", "last_name", "email", "department", "title", "status"]


def read_hris(path: Path) -> dict[str, dict]:
    """Read an HRIS export into {employee_id: row}.

    Safety: refuses any email outside @example.test, so real people can never be fed
    into the automation by accident.
    """
    people: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in HRIS_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path}: missing columns {missing}")
        for line_no, raw in enumerate(reader, start=2):
            row = {k: (v or "").strip() for k, v in raw.items() if k}
            row["email"] = row["email"].lower()
            row["status"] = (row["status"] or "active").lower()
            if not row["email"].endswith(FAKE_EMAIL_DOMAIN):
                raise ValueError(f"{path}:{line_no}: only {FAKE_EMAIL_DOMAIN} test addresses are allowed")
            if row["employee_id"] in people:
                raise ValueError(f"{path}:{line_no}: duplicate employee_id {row['employee_id']}")
            people[row["employee_id"]] = row
    return people


def display_login(login: str | None) -> str:
    """How a login is shown in reports, alerts and console output.

    Fake @example.test logins are shown as-is. Anything else (for example the real admin
    account you use to sign in to your test org) is replaced by a short stable hash, so
    live reports, alert files and screenshots never show a real email address.
    """
    if not login:
        return ""
    if login.lower().endswith(FAKE_EMAIL_DOMAIN):
        return login
    return "non-test-account-" + hashlib.sha256(login.lower().encode()).hexdigest()[:6]


def to_okta_profile(person: dict) -> dict:
    return {
        "firstName": person["first_name"],
        "lastName": person["last_name"],
        "email": person["email"],
        "login": person["email"],
        "department": person["department"],
        "title": person["title"],
        "employeeNumber": person["employee_id"],
    }


# ----------------------------------------------------------------------- audit log


class AuditLog:
    """Append-only JSON Lines audit trail: one JSON object per line.

    Why JSONL: each action is written the moment it happens (a crash can't lose or
    corrupt earlier lines), it's easy to grep, and SIEMs ingest it directly.
    The actor is the automation's own identity, not the OS user running it, the
    same way a real deployment would run as a service account.
    """

    def __init__(self, path: Path | None, *, actor: str, mode: str, run_id: str | None = None):
        self.path = path
        self.actor = actor
        self.mode = mode  # "dry-run" or "applied"
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.entries: list[dict] = []
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, action: str, target: str, *, result: str, **details: Any) -> dict:
        entry = {"ts": utc_now_iso(), "run_id": self.run_id, "actor": self.actor,
                 "mode": self.mode, "action": action, "target": target,
                 "result": result, "details": details}
        self.entries.append(entry)
        if self.path is not None:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=False) + "\n")
        return entry


# ------------------------------------------------------------------- notification


def notify(text: str, webhook_url: str | None = None, post: Any = None) -> str:
    """Send a message to Slack if SLACK_WEBHOOK_URL is set, otherwise print it.

    Returns "slack" or "printed". Never raises: a failed notification must not abort
    a half-finished JML run. Only hooks.slack.com URLs are used, so a typo'd setting
    can't send lab data to some other host.
    """
    url = (webhook_url if webhook_url is not None else os.getenv("SLACK_WEBHOOK_URL", "")).strip()
    if url:
        register_secret(url)  # the webhook URL is itself a credential: mask it in logs
        if not url.startswith("https://hooks.slack.com/"):
            log.warning("SLACK_WEBHOOK_URL is not a hooks.slack.com URL; printing instead")
        else:
            try:
                resp = (post or requests.post)(url, json={"text": text}, timeout=10)
                resp.raise_for_status()
                return "slack"
            except requests.RequestException as exc:
                log.warning("Slack notification failed (%s); printing instead", type(exc).__name__)
    print("\n[notification]\n" + text)
    return "printed"


# ---------------------------------------------------------------------- CLI helpers


def add_common_args(parser: argparse.ArgumentParser, writes: bool = True) -> None:
    if writes:
        parser.add_argument("--apply", action="store_true",
                            help="actually make changes (default is a dry-run that changes nothing)")
    parser.add_argument("--demo", action="store_true",
                        help="offline mode: use demo/fixtures instead of the Okta API (or set DEMO_MODE=1)")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")


def open_client(args: argparse.Namespace) -> OktaClient | FixtureClient:
    """Build the client and, for live --apply runs, check the allowlist before anything else."""
    setup_logging(getattr(args, "verbose", False))
    client = get_client(demo=args.demo, allow_writes=getattr(args, "apply", False))
    if getattr(args, "apply", False) and isinstance(client, OktaClient):
        # Fail fast: refuse before even reading, not halfway through a run.
        assert_org_allowed(client.config.org_url, client.config.allowed_org)
    return client


def banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


__all__ = ["OUT_DIR", "OktaAPIError", "AuditLog", "add_common_args", "banner", "desired_groups",
           "display_login",
           "load_role_map", "managed_groups", "notify", "open_client", "read_hris", "to_okta_profile",
           "utc_now_iso"]
