# Lab walkthrough, with screenshots

A guided tour of what the lab does, step by step. Each screenshot has a short explanation of
what you're looking at and why it matters.

- **Terminal screenshots** are generated from the real output of the command on their first line
  by [`demo/make_screenshots.py`](../demo/make_screenshots.py), trimmed where you see `...`.
- **Okta screenshots** are from my own Okta trial org after a live run. Every user in them is
  fake (`@example.test`), and the client IP address in the System Log is blacked out.

Contents:
1. [Joiner / mover / leaver](#1-joiner--mover--leaver)
2. [The same run in a real Okta org](#2-the-same-run-in-a-real-okta-org)
3. [A least-privilege service app](#3-a-least-privilege-service-app)
4. [Access review](#4-access-review)
5. [Detections](#5-detections)
6. [From alert to response](#6-from-alert-to-response)

---

## 1. Joiner / mover / leaver

### Plan first: the dry-run

![JML dry-run](screenshots/01-jml-dry-run.svg)

**What you see:** the script compares two HR exports (`hris.csv` → `hris_next.csv`) and turns the
differences into a plan for Okta. It found 2 joiners, 2 movers and 2 leavers.
- **Joiner** (Morgan): created as `STAGED` (no activation email) and added to the baseline group
  plus their department group, as defined in [`config/role_map.yaml`](../config/role_map.yaml).
- **Mover** (Casey, Sales → Finance): added to Finance, removed from Sales. Casey also has
  *Project-Atlas*, a group that was granted by hand. The automation **doesn't remove it**: it flags
  it for review, so a script never silently undoes a human decision.
- **Leaver** (Emery): suspend first, then end sessions and OAuth tokens, then record the groups
  and remove them. Steps Okta can't do (laptop, mailbox, files) are flagged for a person.

**Why it matters:** nothing changes without `--apply`. You read the plan, then decide.

### Apply it, with an audit trail

![JML apply and audit log](screenshots/02-jml-apply-audit.svg)

**What you see:** the same plan, now applied (`[+]`), and the last entries of `out/audit.jsonl`.
Every action is one JSON line: time, run ID, actor (the automation's own identity), action,
target and result.

**Why it matters:** JSON Lines is append-only, easy to search, and a SIEM can ingest it as-is.
The leaver's previous groups are recorded, so an HR mistake can be undone.

### Run it again: nothing changes

![JML re-run is idempotent](screenshots/03-jml-rerun-idempotent.svg)

**What you see:** the second run plans **0 changes**, and all 6 people are "already in sync".

**Why it matters:** the script compares the HR data with what Okta has *right now*, not just with
the CSV diff. So it's safe to schedule, and if a run fails halfway you simply run it again.

---

## 2. The same run in a real Okta org

These are from my own Okta trial org, after `python -m src.seed_users --apply` and
`python -m src.jml --apply`, run with the OAuth service app.

### The people

![Okta Directory: People](screenshots/okta-01-people.png)

The fake employees the scripts created. They're **Staged** (created, not activated, so no emails).
Emery and Harper, the two leavers, are **Deactivated**. Okta only lets you *suspend* an active user,
and these two were never activated, so the script chose *deactivate* for them.

### The mover's new group

![Okta Finance group members](screenshots/okta-02-finance-group.png)

The Finance group: Casey (the mover) and Quinn (the new joiner) were added, and Emery (the leaver)
was removed.

### Okta's own audit trail

![Okta System Log: group removals](screenshots/okta-03-system-log-jml-changes.png)

The System Log shows the **service app** (`corporate-identity-lab`) as the actor: it removed the
leavers from their groups and moved Casey out of Sales. That's a second, independent record next
to the lab's own JSONL audit log. *(Client IP address blacked out.)*

### And a re-run against the real org

![Live JML re-run](screenshots/08-live-jml-rerun.svg)

The same idempotency check as above, this time against the live org: **0 changes planned**.

---

## 3. A least-privilege service app

![Live OAuth check](screenshots/07-live-okta-check.svg)

The scripts sign in as an **OAuth 2.0 service app** using a private key (`private_key_jwt`), not an
admin's API token. The private key never leaves the machine; only a short-lived signed assertion is
sent. This dry-run token got **read-only** scopes. Only `--apply` runs ask for the `manage` scopes.

![Granted API scopes](screenshots/okta-04-service-app-scopes.png)

Only the 6 scopes the lab needs are granted.

![Admin role of the service app](screenshots/okta-05-service-app-admin-role.png)

The app also holds the *Organization Administrator* role. Okta allows an action only if both the
token's scopes **and** the app's role allow it. I deliberately didn't use *Super Administrator*.
The trade-off: in my org, Org Admin can't list who holds admin roles, so the access review reports
that one check as "not available" instead of failing (see the [README limitations](../README.md#limitations)).

---

## 4. Access review

![Access review](screenshots/04-access-review.svg)

**What you see** (on the offline demo org):
- **no MFA:** Devon and Logan, high risk
- **admin roles:** a Super Admin, a Help Desk admin, and Blake's **brand-new** Org Admin role,
  flagged because it was granted in the last 7 days
- **suspended but still in groups:** Sam, who left before this automation existed. The two leavers
  from section 1 are *not* listed, because the JML leaver flow already cleaned them up.
- **inactive:** Finley, no sign-in for 60 days
- **no groups:** Jordan
- **weak MFA:** Finley's only factor is SMS, which can be phished or SIM-swapped

**Why it matters:** each finding comes with a recommended action in `out/access_review.md`. The
report is read-only, and it hides any login that isn't a fake `@example.test` one.

---

## 5. Detections

![Detections firing](screenshots/05-detections.svg)

Three rules over the Okta System Log, each mapped to MITRE ATT&CK and linked to a runbook section:

1. **MFA reset followed by sign-in or new device** (T1556.006, T1098.005): the help desk reset
   Devon's MFA, and 12 minutes later someone signed in from another country on a new device. This
   is the help-desk social engineering pattern.
2. **New admin role granted** (T1098.003): Blake became Org Admin. It's the same person the access
   review flagged, so the two tools agree.
3. **Failed sign-ins followed by a success** (T1110.001): 6 failures, then a success, from one IP.
   Password guessing that worked.

![Near-miss tests](screenshots/06-tests.svg)

**Why it matters:** a detection is only useful if it's quiet when it should be. The tests also
cover look-alikes that must **not** alert: a sign-in 31 minutes after a reset, an admin role being
*revoked*, only 4 failures, a success that comes too late, failures spread across different users.

---

## 6. From alert to response

Each alert links to its playbook in the [IR runbook](ir_runbook.md). For example,
[Rule 1](ir_runbook.md#rule-1-mfa-reset-followed-by-sign-in-or-new-device) says what to check first
(who did the reset, was there a ticket, call the user on a known number) and what to do if it's
real (suspend, clear sessions, reset factors again).

The [example incident write-up](example_incident_writeup.md) is a blameless review of the first
alert, written as a **simulated** incident: timeline, root cause (help desk identity checks),
and action items.

---

## How to reproduce

```bash
python tasks.py demo --step          # the whole flow offline, one step at a time
python demo/make_screenshots.py      # regenerate the terminal screenshots
```

Live runs need your own test org; see [Live setup](../README.md#live-setup-your-own-okta-test-org).
