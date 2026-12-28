# Incident response runbook: compromised Okta account

A runbook for the moment an alert (or a person) says "this Okta account may be compromised".
It's written for this lab's test org, but the steps are the ones you'd follow in a real one.
Each detection rule has its own section at the end; alerts link straight to it.

> Lab note: everything here runs against a personal test org with fake `@example.test` users.
> In a real company, follow your own escalation and legal/HR process first.

## Contents

- [1. Triage](#1-triage)
- [2. Collect evidence from Okta](#2-collect-evidence-from-okta)
- [3. Contain](#3-contain)
- [4. Scope](#4-scope)
- [5. Notify](#5-notify)
- [6. Recover](#6-recover)
- [7. Follow up](#7-follow-up)
- Detection playbooks: [Rule 1](#rule-1-mfa-reset-followed-by-sign-in-or-new-device),
  [Rule 2](#rule-2-new-admin-role-granted), [Rule 3](#rule-3-failed-sign-ins-followed-by-a-success)

## 1. Triage

Goal: decide quickly whether this is real and how bad it could be. Aim for the first 15 minutes.

- **Who is the user?** Role, department, manager. Do they have admin roles in Okta or any app?
- **What fired, and when?** Rule, time window, source IP and location, device and user agent.
- **Does it match the user's normal pattern?** Usual country, IPs, devices and working hours.
- **Was there a legitimate reason?** A help desk ticket, a lost phone, travel, a planned role change.
- **Can we reach the user on a known channel?** Use a phone number from HR records or the
  manager, never a number given in the ticket or the chat that started this.
- **Severity:** treat it as **high** if the account has admin rights, the sign-in shows new
  device/country signals, or the user doesn't recognise the activity.

If you can't rule out compromise within the triage window, contain first and investigate after.
Suspending a legitimate user for an hour costs much less than leaving an attacker signed in.

## 2. Collect evidence from Okta

Save evidence **before** you change anything. Containment adds new events, and investigations
need the original timeline.

1. Export the user's System Log events (Admin Console → Reports → System Log, or the API) for
   at least 7 days before the alert. Useful System Log filters:
   - `actor.alternateId eq "user@example.test"`: everything the user did
   - `target.alternateId eq "user@example.test"`: everything done *to* the user (resets, role grants)
   - `client.ipAddress eq "203.0.113.77"`: everything from a suspicious IP, across all users
   - `eventType eq "user.session.start" and outcome.result eq "FAILURE"`: failed sign-ins
2. From this lab, re-run the detections with JSON output and keep the file:
   `python -m src.detections.runner --source api --hours 168 --format json > evidence_alerts.json`
3. Record the user's current state: status, enrolled factors, admin roles, groups and assigned
   apps (`python -m src.access_review` covers factors, roles and groups).
4. Write down every timestamp in UTC.

## 3. Contain

Do these in order. The order matters: lock the door, then end what's already inside.

| Step | Why | Okta Admin Console | API / this lab |
|---|---|---|---|
| 1. Suspend the user (or reset the password if the business needs them working) | Stops new sign-ins | Directory → People → user → More Actions → Suspend | `POST /api/v1/users/{id}/lifecycle/suspend` (the JML leaver does this) |
| 2. Clear all sessions **and** OAuth tokens | Suspending doesn't end sessions that already exist | user → More Actions → Clear User Sessions | `DELETE /api/v1/users/{id}/sessions?oauthTokens=true` (the JML leaver does this) |
| 3. Reset MFA factors | Removes any factor or device the attacker enrolled | user → Reset Multifactor | Factor management API |
| 4. Remove admin roles (temporarily) | Limits damage if the account had admin rights | Security → Administrators | Role assignment API |
| 5. Check downstream apps | Okta can't see everything an attacker did once inside an app | Each app's admin console | (manual) |

Downstream checks (step 5). These are the things attackers use to keep access after you've locked Okta:
- OAuth grants and connected apps in email and file-sharing apps
- mail forwarding rules, inbox rules and mailbox delegates
- API tokens, personal access tokens and SSH keys in developer tools
- MFA devices registered directly in apps that have their own sign-in

## 4. Scope

- **Same IP, other users?** Search the System Log by `client.ipAddress`. Password spraying
  hits many accounts from a few IPs.
- **What did the account do?** If it had admin rights: users created, roles granted, policies
  or MFA settings changed, API tokens created (filter on `actor.id`).
- **Which apps were accessed** during the suspicious window (`user.authentication.sso` events)?
- **Is the user's own device compromised?** Malware stealing session cookies won't show as
  failed logins at all. Involve endpoint security.

## 5. Notify

- The user's manager, and the user through a verified channel.
- Your security lead / incident commander. Open an incident record and keep a timeline in it.
- If personal or customer data may be involved: legal/privacy, according to your process.
- App owners for any downstream app the account used.

## 6. Recover

- Confirm the user's identity in person or on video before giving access back.
- Reset the password, then re-enroll MFA with a phishing-resistant factor where possible.
- Unsuspend the user, then restore only the groups and roles they still need (the JML audit
  log records the groups that were removed).
- Watch the account more closely for a few days (sign-ins, factor changes).

## 7. Follow up

- Write a blameless post-incident review ([template](incident_writeup_template.md),
  [example](example_incident_writeup.md)).
- Tune the detection if it was noisy or slow, and add a test for the case you just saw.
- Fix the control that failed (for example: help desk identity verification, or admin MFA strength).

---

## Detection playbooks

### Rule 1: MFA reset followed by sign-in or new device

**Means:** someone removed or reset a user's MFA, and within 30 minutes that user signed in,
enrolled a new factor or registered a new device. This is the help-desk takeover pattern:
an attacker convinces the help desk to reset MFA, then enrolls their own phone.

**Check first:**
- Who did the reset (the `actor` in the first evidence event)? The help desk, an admin, or the user?
- Is there a ticket for it, and was the requester's identity verified properly?
- Is the follow-up sign-in from the user's usual IP, country and device? Look at the
  `behaviors` field: `New Device=POSITIVE`, `New Country=POSITIVE`, `Velocity=POSITIVE`.
- Call the user on a known number: did they just get a new phone?

**If benign:** note the ticket in the alert and close it. **If not:** contain immediately
(section 3). Also reset the factors again, because the attacker's device is now enrolled.

**Tuning ideas:** raise the severity when the follow-up has new-device/new-country signals,
or when the reset was done by the help desk rather than the user.

### Rule 2: New admin role granted

**Means:** an Okta admin role was assigned to a user or group. Attackers grant themselves
admin rights to keep access (MITRE T1098.003).

**Check first:**
- Is there an approved ticket or access request for this exact role and person?
- Who granted it, and is *that* admin's recent activity normal? A compromised admin account
  granting roles is the worst case.
- Is it a high-risk role (Super Admin, Org Admin)? Is it a self-grant?

**If benign:** link the approval and close it. Check that the admin uses phishing-resistant MFA.
**If not:** remove the role, then treat **both** accounts (granter and receiver) as compromised.

**Tuning ideas:** suppress grants that match an approved change ticket; never suppress Super Admin grants.

### Rule 3: Failed sign-ins followed by a success

**Means:** 5 or more failed sign-ins for one user, then a success within 10 minutes of them.
That's a password guessing attempt that worked, or a user who mistyped a lot.

**Check first:**
- Are the failures and the success from the same IP as the user's normal sign-ins?
- What's the user agent? A browser is more likely the user; `python-requests` or `curl` is not.
- Did MFA happen after the password succeeded? If MFA was required and passed, the password
  may be compromised but the account may not be.
- Are other users seeing failures from the same IP (password spraying)?

**If benign:** close it, and suggest the user update the password saved on their phone or mail client.
**If not:** reset the password, clear sessions and check for new factors; block the IP at the
network zone level if it's clearly hostile.

**Tuning ideas:** in Okta Identity Engine orgs, check which event type your failed sign-ins
actually produce (see [attack_simulation_checklist.md](attack_simulation_checklist.md)) and
add it to the rule's `event_types` if needed.
