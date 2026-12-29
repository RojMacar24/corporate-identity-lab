# Okta Identity Security Lab

[![CI](https://github.com/RojMacar24/okta-identity-security/actions/workflows/ci.yml/badge.svg)](https://github.com/RojMacar24/okta-identity-security/actions/workflows/ci.yml)

**An Okta lab that turns HR changes into joiner/mover/leaver actions, reviews who has risky access, and detects
account-takeover patterns in the Okta System Log, with an offline demo that runs with zero credentials.**

<p align="center">
  <img src="docs/demo.gif" width="720" alt="Demo in 7 steps. 1: a JML dry-run turns HR changes into a plan for 2 joiners, 2 movers and 2 leavers without changing anything. 2: the same plan applied, with the JSON Lines audit log. 3: a second run plans 0 changes. 4: the fake users in a real Okta trial org, with the two leavers deactivated. 5: the Okta System Log showing the lab's service app removing group memberships. 6: an access review listing missing MFA, admin roles, an inactive user and a suspended user still in groups. 7: three detections firing: an MFA reset followed by a foreign sign-in, a new Org Admin role, and password guessing that succeeded.">
</p>
<p align="center"><em>The offline demo drawn from its real output, plus the same run in a real Okta trial org (fake users only).
Want to pause? <a href="#step-by-step">Open any step below</a> to see its screen standing still, or read the
<a href="docs/walkthrough.md">full walkthrough with screenshots →</a></em></p>

## Highlights

- **Joiner / mover / leaver, end to end.** Two HR exports go in; Okta users, groups and statuses come out. Each
  person is reconciled against what Okta has *right now*, so a second run changes nothing and a failed run can
  simply be run again.
- **Safe by default.** Every script is a dry-run until you add `--apply`. Writes only go to the one allowlisted
  org, there's no delete path, and every action lands in a JSON Lines audit log.
- **Least-privilege access to Okta.** An OAuth 2.0 service app signs in with a private key that never leaves the
  machine. Dry-runs get read-only scopes, and the app holds Org Admin, not Super Admin.
- **Finds risky access and attacks.** An access review flags missing or weak MFA, admin roles, and stale or
  orphaned accounts. Three System Log detections catch MFA-reset takeovers, new admin roles and password guessing,
  each mapped to MITRE ATT&CK and linked to a runbook.
- **Runs anywhere, thoroughly tested.** An offline demo org needs no credentials. 130 tests, including attacks
  that must *not* alert, run on Linux and Windows on every push. It has also been run against a real Okta trial org.

<p align="center">
  <img src="docs/screenshots/okta-03-system-log-jml-changes.png" width="640" alt="The Okta System Log in a trial org: five 'Remove user from group membership' events, all SUCCESS, with the actor corporate-identity-lab (the service app) and the targets Harper Vale, Emery Stone and Casey Lund with their groups. The client IP addresses are blacked out.">
</p>
<p align="center"><em>In a real Okta trial org, the System Log shows the lab's service app carrying out the leaver and mover
changes (client IP blacked out).</em></p>

**Tech:** Python 3.11+ · Okta Management API · OAuth 2.0 client credentials (`private_key_jwt`) · Okta System Log ·
MITRE ATT&CK · pytest · GitHub Actions

## What it does

A self-contained lab for the identity side of corporate security:

- **Joiners** are created in Okta as Staged users (no activation emails) with the baseline group and their
  department's group, from an RBAC model in [`config/role_map.yaml`](config/role_map.yaml).
- **Movers** get their profile updated, the new department's group added and the old one removed. Groups granted
  by hand, outside the model, are kept and flagged for review.
- **Leavers** are suspended (or deactivated if they were never active), their sessions and OAuth tokens are
  revoked, and their groups are recorded and then removed. Offboarding steps Okta can't do, like collecting the
  laptop, are flagged for a person.
- An **access review** writes a CSV and Markdown report of risky or stale access, with a recommended action for each finding.
- **Detections** read the Okta System Log and raise JSON alerts, each linked to its section of an
  [incident response runbook](docs/ir_runbook.md).

```text
 Inputs                         The lab (src/)                                 Okta
 ──────                         ──────────────                                 ────
 hris.csv → hris_next.csv ──▶  jml.py: who joined, moved, left  ──dry-run──▶  plan only, nothing changes
 role_map.yaml            ──▶  which groups each person gets    ──--apply──▶  create / move / suspend
                               out/audit.jsonl ◀── every action, planned or applied
                               access_review.py  ◀──────────────────────────  users, MFA, admin roles, groups
                               └─▶ out/access_review.md + .csv
                               detections/ (3 rules)  ◀─────────────────────  System Log events
                               └─▶ out/alerts.json ──▶ docs/ir_runbook.md
```

## Step by step

The demo above, one screen at a time and in the same order. Click a step to open its screen. The
[walkthrough](docs/walkthrough.md) explains each one in more detail.

<details>
<summary><b>1. Plan first:</b> a dry-run turns the HR changes into a plan. Nothing changes.</summary>
<br>
<img src="docs/screenshots/01-jml-dry-run.svg" width="720" alt="JML dry-run: the plan for 2 joiners, 2 movers and 2 leavers, with 0 changes made">

[More in the walkthrough →](docs/walkthrough.md#plan-first-the-dry-run)
</details>

<details>
<summary><b>2. Apply:</b> the same plan, applied, with every action in the audit log.</summary>
<br>
<img src="docs/screenshots/02-jml-apply-audit.svg" width="720" alt="JML apply, followed by the JSON Lines audit log">

[More in the walkthrough →](docs/walkthrough.md#apply-it-with-an-audit-trail)
</details>

<details>
<summary><b>3. Run it again:</b> 0 changes. It's idempotent, so a failed run can simply be run again.</summary>
<br>
<img src="docs/screenshots/03-jml-rerun-idempotent.svg" width="720" alt="A second JML apply: 0 changes applied, 6 people already in sync">

[More in the walkthrough →](docs/walkthrough.md#run-it-again-nothing-changes)
</details>

<details>
<summary><b>4. In a real Okta org:</b> the fake users it created, and the two leavers deactivated.</summary>
<br>
<img src="docs/screenshots/okta-01-people.png" width="720" alt="Okta Directory, People: the lab's fake example.test users, with the two leavers deactivated">

[More in the walkthrough →](docs/walkthrough.md#2-the-same-run-in-a-real-okta-org)
</details>

<details>
<summary><b>5. Okta's own System Log:</b> the lab's service app making the changes, with only the access it needs.</summary>
<br>
<img src="docs/screenshots/okta-03-system-log-jml-changes.png" width="720" alt="Okta System Log: the lab's service app removing group memberships, with the client IP blacked out">

[More in the walkthrough →](docs/walkthrough.md#oktas-own-audit-trail) ·
[How the service app is locked down →](docs/walkthrough.md#3-a-least-privilege-service-app)
</details>

<details>
<summary><b>6. Access review:</b> missing MFA, admin roles, stale accounts, and a suspended user still in groups.</summary>
<br>
<img src="docs/screenshots/04-access-review.svg" width="720" alt="Access review: 9 findings grouped by check, each with a severity. Read-only, nothing was changed.">

[More in the walkthrough →](docs/walkthrough.md#4-access-review)
</details>

<details>
<summary><b>7. Detections:</b> three alerts, and the look-alikes that stay quiet.</summary>
<br>
<img src="docs/screenshots/05-detections.svg" width="720" alt="Three detections firing: an MFA reset followed by a foreign sign-in, a new Org Admin role, and password guessing that succeeded">

[More in the walkthrough →](docs/walkthrough.md#5-detections)
</details>

## Run it yourself

The offline demo needs only Python 3.11 or newer:

```bash
git clone https://github.com/RojMacar24/okta-identity-security.git
cd okta-identity-security
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python tasks.py install
python tasks.py demo --step        # press Enter between steps
```

To run it against your own Okta test org, **[docs/SETUP.md](docs/SETUP.md)** walks through it step by step:
the service app, its key and scopes, every command, and what each sign-in error means.

## Project layout

```text
src/                           the lab (run any part with: python -m src.<name>)
├── okta_client.py             Okta API client: paging, rate limits, allowlist guard, secret masking;
│                              plus FixtureClient, the offline Okta org used by the demo and the tests
├── okta_auth.py               OAuth 2.0 service app sign-in (private_key_jwt), and the keygen / check commands
├── seed_users.py              creates the starting users and groups from the HR export
├── jml.py                     joiner / mover / leaver: HR diff, reconcile against Okta, audit log
├── access_review.py           risky or stale access, as a CSV and Markdown report
├── common.py                  role map, HR file parsing, audit log, notifications
└── detections/                three System Log rules, their metadata, and the runner
config/role_map.yaml           RBAC as code: department and title → Okta groups
data/                          fake HR exports, before and after
demo/
├── build_fixtures.py          generates the offline Okta org in demo/fixtures/
├── make_screenshots.py        turns real command output into the terminal screenshots
└── make_demo_gif.py           builds docs/demo.gif from real output and the Okta screenshots
docs/
├── walkthrough.md             every screenshot, explained
├── SETUP.md                   run it offline or against your own Okta test org
├── architecture.md            data flow, safety layers and the OAuth flow, as diagrams
├── ir_runbook.md              compromised-account runbook, with one playbook per detection
├── example_incident_writeup.md  a SIMULATED, blameless write-up of the first alert
├── attack_simulation_checklist.md, okta_workflows_checklist.md, incident_writeup_template.md
└── BUILD_LOG.md               build checklist, design decisions and why
tests/                         offline tests: no network, no credentials
tasks.py                       install / test / demo / record / check (no make needed)
```

## How it works

**Dry-run first.** Every script that can change something prints its plan and writes it to the audit log as a
dry-run. Only `--apply` makes changes, and with OAuth a dry-run's access token doesn't even carry write scopes.

**Allowlist guard.** Writes are refused unless `OKTA_ALLOWED_ORG` exactly matches the host in `OKTA_ORG_URL`. Each
script checks this before it starts, and every write method in the client checks it again, so a future script that
forgets still can't write to the wrong org. An exact match means a lookalike host doesn't pass.

**Reconcile, don't replay.** JML diffs the two HR exports by employee ID, then compares each person with their
current state in Okta and only does what's missing. That's why a second run changes nothing, and why a run that
failed halfway can simply be run again.

**Leavers.** The order matters: lock the account first (suspend, or deactivate if Okta won't suspend it because it
was never active), then revoke sessions and OAuth tokens, then record the groups and remove them. A suspended or
deactivated person who shows up again is never re-enabled automatically; that's left to a human.

**Movers and exceptions.** Only groups listed in the role map are added or removed. A group someone was given by
hand is kept and flagged for review, so the automation never silently undoes a human decision.

**Signing in to Okta.** The lab signs in as an OAuth 2.0 service app: it signs a short-lived JWT with a private key
and swaps it for a one-hour access token. Okta allows an action only if both the token's scopes and the app's
admin role allow it. An API token also works as a fallback, but it carries every right of the admin who made it.

**Rate limits and paging.** On HTTP 429 the client waits as long as Okta says (`Retry-After` or
`X-Rate-Limit-Reset`, capped at 60 seconds). Only reads are retried on server or network errors, because a write
that timed out may already have happened. Paging follows Okta's `next` links, and only to the same host.

**Access review.** Read-only. If Okta refuses one check (401 or 403, for example a missing scope), the report
marks that check "not available" and runs the rest. Logins that aren't fake `@example.test` ones, such as your own
admin account, are hidden in every report and alert.

**Detections.** Each rule declares the event types it needs, so the System Log query asks only for those.

| Rule | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| MFA reset followed by sign-in or new device | MFA removed or reset, then the same user signs in, enrolls a factor or adds a device within 30 min | high | T1556.006, T1098.005 |
| New admin role granted | A user or group gets an admin role (standard or custom) | medium; high for Super/Org Admin or a self-grant | T1098.003 |
| Failed sign-ins followed by a success | 5 or more failures, then a success for the same user within 10 min | high | T1110.001, T1078.004 |

Alert IDs are a hash of the rule and its evidence events, so re-running over the same events gives the same IDs
and a SIEM can de-duplicate them.

**Audit log.** `out/audit.jsonl` gets one JSON object per action, written the moment it happens: time, run ID, the
automation's identity as the actor, action, target, result, and details such as the groups a leaver had.

## Tests

```bash
python tasks.py test       # or: python -m pytest
python tasks.py check      # pre-publish checks: tests, secret scan, private files, file list
```

The tests use the offline Okta org and a fake HTTP session, and a fixture blocks any real network call, so they
need no accounts. They cover the allowlist guard, rate limits and paging, each JML path, idempotency, the access
review checks, and every detection's true positives and near misses. GitHub Actions runs them, plus the offline
demo, on Linux and Windows with Python 3.11 and 3.12 on every push and pull request.

## Limitations

- **A lab, not production.** It runs against a personal test org with synthetic users. It has not been run in a
  company environment, and there are no real-world metrics here.
- **Live mode** has been run against my own Okta trial org with the OAuth service app: the read-only `check`, seed
  (dry-run, then `--apply`), JML (dry-run, `--apply`, then a re-run that planned 0 changes), the access review and
  the detections over the live System Log. Everything is also covered by tests with mocked HTTP responses.
- **Admin role check needs more rights.** With the *Organization Administrator* role, my org answered 403 when
  listing users' admin role assignments, so the access review reports that check as "not available". Granting
  *Super Administrator* would fix it but breaks least privilege; a custom admin role limited to viewing admin
  assignments is the better fix where custom roles are available.
- **Detections run on demand** over a bounded time window, not on a live stream, so a pattern that starts just
  before the window can be missed. In production this logic would run in a SIEM on streamed System Log events.
- **Event types differ between orgs.** In Okta Identity Engine orgs, failed sign-ins can be logged as other
  authentication events; the [attack simulation checklist](docs/attack_simulation_checklist.md) shows how to check and tune.
- **API usage:** the access review makes three API calls per user, fine for a lab but needing batching at scale.
- **DPoP** (proof-of-possession tokens) isn't implemented; the service app must have it turned off.

## Ideas for extending the lab

- **A real HR source:** read joiners and leavers from an HRIS (Workday, BambooHR) instead of CSV files, on a
  schedule or from HR events, and provision apps from Okta with SCIM.
- **Approvals for privileged access:** time-limited admin roles behind an access request.
- **Streaming detections:** send System Log events to a SIEM (log streaming or Event Hooks) and route alerts to an
  on-call queue, with a SOAR doing the first containment steps.
- **Okta Workflows:** the same JML flows built without code; see the [checklist](docs/okta_workflows_checklist.md).

See [SECURITY.md](SECURITY.md) for how credentials and data are handled.

## Author and license

Built by [@RojMacar24](https://github.com/RojMacar24) with [Claude Code](https://claude.com/claude-code), and
reviewed by me. The design decisions and the reasons for them are in [docs/BUILD_LOG.md](docs/BUILD_LOG.md).

Licensed under the [MIT License](LICENSE).
