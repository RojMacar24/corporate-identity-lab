"""The three detection rules.

Event types were checked against Okta's Event Types reference
(developer.okta.com/docs/reference/api/event-types/). Thresholds and windows are class
attributes, so they're easy to tune and easy to see in a code review.
"""

from __future__ import annotations

from datetime import timedelta

from src.common import display_login
from src.detections.base import (Mitre, Rule, actor, behaviors, failed, involves, login_of, subject,
                                  succeeded, ts, where)


class MfaResetThenAccess(Rule):
    """An MFA reset is how account takeovers via the help desk work: the attacker talks the
    help desk into resetting the victim's MFA, then signs in and enrolls their own device."""

    id = "okta-mfa-reset-then-access"
    name = "MFA reset followed by sign-in or new device"
    description = ("A user's MFA factor was removed or all factors were reset, and within 30 minutes the "
                   "same user signed in, enrolled a new factor or registered a new device.")
    severity = "high"
    mitre = (Mitre("T1556.006", "Modify Authentication Process: Multi-Factor Authentication",
                   "Credential Access, Defense Evasion, Persistence"),
             Mitre("T1098.005", "Account Manipulation: Device Registration", "Persistence, Privilege Escalation"))
    false_positives = ("Normal MFA recovery looks the same: someone loses their phone, the help desk resets "
                       "MFA and the user signs in and re-enrolls right away. Confirm with the user on a known "
                       "phone number (not one given in the ticket). More suspicious when the sign-in comes "
                       "from a new device, IP or country, or the reset request came from an unusual channel.")
    runbook_anchor = "rule-1-mfa-reset-followed-by-sign-in-or-new-device"

    TRIGGERS = ("user.mfa.factor.deactivate", "user.mfa.factor.reset_all")
    FOLLOW_UPS = ("user.session.start", "user.mfa.factor.activate", "device.enrollment.create", "device.user.add")
    event_types = TRIGGERS + FOLLOW_UPS
    window = timedelta(minutes=30)

    @staticmethod
    def _describe(event: dict) -> str:
        kind = event["eventType"]
        if kind == "user.session.start":
            text = f"sign-in from {where(event)}"
        elif kind == "user.mfa.factor.activate":
            text = f"new MFA factor enrolled from {where(event)}"
        else:
            text = f"new device registered ({kind}) from {where(event)}"
        signals = behaviors(event)
        return f"{text} [{signals}]" if signals else text

    def evaluate(self, events: list[dict]) -> list[dict]:
        events = sorted(events, key=ts)
        alerts, used_follow_ups = [], set()
        for i, trigger in enumerate(events):
            if trigger.get("eventType") not in self.TRIGGERS or not succeeded(trigger):
                continue
            user = subject(trigger)
            start = ts(trigger)
            follow_ups = [e for e in events[i + 1:]
                          if e.get("eventType") in self.FOLLOW_UPS and succeeded(e)
                          and involves(e, user.get("id", "")) and ts(e) - start <= self.window]
            # Several factor removals in a row lead to the same sign-in: alert once.
            if not follow_ups or follow_ups[0].get("uuid") in used_follow_ups:
                continue
            used_follow_ups.add(follow_ups[0].get("uuid"))
            minutes = int((ts(follow_ups[0]) - start).total_seconds() // 60)
            by = "the user themselves" if actor(trigger).get("id") == user.get("id") \
                else display_login(login_of(actor(trigger)))
            what = "reset all MFA factors" if trigger["eventType"].endswith("reset_all") else "removed an MFA factor"
            summary = (f"{by} {what} for {display_login(login_of(user))}; "
                       f"{minutes} min later: {self._describe(follow_ups[0])}")
            alerts.append(self.alert(user=login_of(user), summary=summary, evidence=[trigger] + follow_ups))
        return alerts


class AdminRoleGranted(Rule):
    """New admin rights are how attackers keep access (and how insiders over-reach)."""

    id = "okta-admin-role-granted"
    name = "New admin role granted"
    description = "An Okta admin role was assigned to a user or group (standard or custom role)."
    severity = "medium"   # raised to high for Super/Org Admin or a self-grant
    mitre = (Mitre("T1098.003", "Account Manipulation: Additional Cloud Roles", "Persistence, Privilege Escalation"),)
    false_positives = ("Planned changes: a new IT hire, an approved access request, or temporary elevated access. "
                       "Match it to a ticket or approval. Also check who granted it: an admin account that just "
                       "did something unusual may itself be compromised.")
    runbook_anchor = "rule-2-new-admin-role-granted"

    event_types = ("user.account.privilege.grant", "group.privilege.grant", "iam.resourceset.bindings.add")
    HIGH_RISK = ("super", "organization administrator", "org_admin")

    def evaluate(self, events: list[dict]) -> list[dict]:
        alerts = []
        for event in sorted(events, key=ts):
            if event.get("eventType") not in self.event_types or not succeeded(event):
                continue
            debug = (event.get("debugContext") or {}).get("debugData") or {}
            privilege = debug.get("privilegeGranted") or event.get("displayMessage") or "admin role"
            targets = event.get("target") or []
            target = next((t for t in targets if t.get("type") == "User"), targets[0] if targets else actor(event))
            is_user = target.get("type") == "User"
            name = login_of(target) if is_user else (target.get("displayName") or "unknown")
            severity = "high" if any(k in privilege.lower() for k in self.HIGH_RISK) else self.severity
            granted_by = login_of(actor(event))
            shown = display_login(name) if is_user else f"group {name}"
            summary = f"{display_login(granted_by)} granted '{privilege}' to {shown}"
            if actor(event).get("id") and actor(event).get("id") == target.get("id"):
                summary += " (self-granted)"
                severity = "high"
            alerts.append(self.alert(user=name, summary=summary, evidence=[event], severity=severity,
                                     user_is_login=is_user))
        return alerts


class FailedSignInsThenSuccess(Rule):
    """Password guessing that worked: many failures, then a success for the same user."""

    id = "okta-failed-sign-ins-then-success"
    name = "Failed sign-ins followed by a success"
    description = ("5 or more failed sign-ins for the same user, followed by a successful sign-in within "
                   "10 minutes of those failures.")
    severity = "high"
    mitre = (Mitre("T1110.001", "Brute Force: Password Guessing", "Credential Access"),
             Mitre("T1078.004", "Valid Accounts: Cloud Accounts", "Initial Access, Persistence"))
    false_positives = ("A user who changed their password and has an old one saved on a phone or mail client, "
                       "or who just kept mistyping it. Compare the failures' IP and user agent with the user's "
                       "normal ones: the same office IP and browser is likely benign; a new IP or a script "
                       "user agent (python-requests, curl) is not.")
    runbook_anchor = "rule-3-failed-sign-ins-followed-by-a-success"

    event_types = ("user.session.start",)
    threshold = 5
    window = timedelta(minutes=10)

    def evaluate(self, events: list[dict]) -> list[dict]:
        alerts = []
        failures: dict[str, list[dict]] = {}   # login -> failures since their last success
        for event in sorted(events, key=ts):
            if event.get("eventType") not in self.event_types:
                continue
            # Key on the login that was tried (alternateId): failed attempts don't always have a user id.
            who = login_of(actor(event))
            if failed(event):
                failures.setdefault(who, []).append(event)
            elif succeeded(event):
                recent = [f for f in failures.pop(who, []) if ts(event) - ts(f) <= self.window]
                if len(recent) >= self.threshold:
                    span = int((ts(event) - ts(recent[0])).total_seconds() // 60)
                    ips = sorted({(f.get("client") or {}).get("ipAddress") or "?" for f in recent})
                    summary = (f"{len(recent)} failed sign-ins for {display_login(who)} from "
                               f"{', '.join(ips)}, then a successful sign-in from {where(event)} "
                               f"({span} min from first failure to success)")
                    alerts.append(self.alert(user=who, summary=summary, evidence=recent + [event]))
        return alerts


ALL_RULES: list[Rule] = [MfaResetThenAccess(), AdminRoleGranted(), FailedSignInsThenSuccess()]
