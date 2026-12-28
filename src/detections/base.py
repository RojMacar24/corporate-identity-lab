"""Building blocks for detection rules: metadata, event helpers and the alert format.

A rule is plain Python: it gets a list of Okta System Log events (oldest first) and returns
alerts. Each rule carries the metadata an analyst needs when it fires: what it means, how
bad it is, the MITRE ATT&CK technique, known false positives, and where the runbook is.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from src.common import display_login, utc_now_iso
from src.okta_client import utc_from_iso

RUNBOOK = "docs/ir_runbook.md"
SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Mitre:
    technique_id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.technique_id.replace(".", "/") + "/"

    def as_dict(self) -> dict:
        return {"id": self.technique_id, "name": self.name, "tactic": self.tactic, "url": self.url}


class Rule:
    """Base class. Subclasses set the metadata and implement evaluate()."""

    id: str = ""
    name: str = ""
    description: str = ""
    severity: str = "medium"
    mitre: tuple[Mitre, ...] = ()
    false_positives: str = ""
    runbook_anchor: str = ""            # heading anchor in docs/ir_runbook.md
    event_types: tuple[str, ...] = ()   # what to ask the System Log API for

    @property
    def runbook(self) -> str:
        return f"{RUNBOOK}#{self.runbook_anchor}"

    def metadata(self) -> dict:
        return {"id": self.id, "name": self.name, "description": self.description, "severity": self.severity,
                "mitre": [m.as_dict() for m in self.mitre], "false_positives": self.false_positives,
                "runbook": self.runbook, "event_types": list(self.event_types)}

    def evaluate(self, events: list[dict]) -> list[dict]:
        raise NotImplementedError

    def alert(self, *, user: str, summary: str, evidence: list[dict], severity: str | None = None,
              user_is_login: bool = True) -> dict:
        """Build one alert. The id is a hash of the rule and the evidence event ids, so the
        same activity always gives the same alert id (a SIEM/SOAR can de-duplicate on it)."""
        ids = ",".join(e.get("uuid", "") for e in evidence)
        times = [e["published"] for e in evidence]
        return {
            "alert_id": hashlib.sha256(f"{self.id}|{ids}".encode()).hexdigest()[:16],
            "rule_id": self.id,
            "rule_name": self.name,
            "severity": severity or self.severity,
            "user": display_login(user) if user_is_login else user,   # group names aren't masked
            "summary": summary,
            "first_seen": min(times),
            "last_seen": max(times),
            "mitre": [m.as_dict() for m in self.mitre],
            "runbook": self.runbook,
            "false_positive_notes": self.false_positives,
            "evidence": [evidence_of(e) for e in evidence],
            "generated_at": utc_now_iso(),
        }


# ------------------------------------------------------------------- event helpers


def ts(event: dict) -> datetime:
    return utc_from_iso(event["published"])


def succeeded(event: dict) -> bool:
    return (event.get("outcome") or {}).get("result") == "SUCCESS"


def failed(event: dict) -> bool:
    return (event.get("outcome") or {}).get("result") == "FAILURE"


def actor(event: dict) -> dict:
    return event.get("actor") or {}


def user_targets(event: dict) -> list[dict]:
    return [t for t in (event.get("target") or []) if t.get("type") == "User"]


def subject(event: dict) -> dict:
    """The user an event is *about*: the first User target, else the actor.
    (For "admin resets Devon's MFA", the actor is the admin and the subject is Devon.)"""
    targets = user_targets(event)
    return targets[0] if targets else actor(event)


def involves(event: dict, user_id: str) -> bool:
    return actor(event).get("id") == user_id or any(t.get("id") == user_id for t in user_targets(event))


def login_of(ref: dict) -> str:
    return (ref.get("alternateId") or ref.get("id") or "unknown").lower()


def where(event: dict) -> str:
    client = event.get("client") or {}
    geo = client.get("geographicalContext") or {}
    place = ", ".join(p for p in (geo.get("city"), geo.get("country")) if p)
    ip = client.get("ipAddress") or "unknown IP"
    return f"{ip} ({place})" if place else ip


def behaviors(event: dict) -> str:
    """Okta's risk signals on a sign-in, e.g. 'New Device=POSITIVE, New Country=POSITIVE'."""
    raw = ((event.get("debugContext") or {}).get("debugData") or {}).get("behaviors") or ""
    return ", ".join(p.strip() for p in raw.strip("{}").split(",") if p.strip().endswith("=POSITIVE"))


def evidence_of(event: dict) -> dict[str, Any]:
    """A compact, analyst-friendly copy of an event (non-test logins masked)."""
    client = event.get("client") or {}
    return {
        "uuid": event.get("uuid"),
        "published": event.get("published"),
        "eventType": event.get("eventType"),
        "displayMessage": event.get("displayMessage"),
        "outcome": (event.get("outcome") or {}).get("result"),
        "reason": (event.get("outcome") or {}).get("reason"),
        "actor": display_login(login_of(actor(event))),
        "targets": [display_login(login_of(t)) if t.get("type") == "User" else t.get("displayName")
                    for t in (event.get("target") or [])],
        "client": where(event),
        "userAgent": ((client.get("userAgent") or {}).get("rawUserAgent")),
        "behaviors": behaviors(event) or None,
    }
