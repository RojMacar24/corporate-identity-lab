# corporate-identity-lab

[![CI](https://github.com/RojMacar24/corporate-identity-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/RojMacar24/corporate-identity-lab/actions/workflows/ci.yml)

An Okta-based lab for **joiner/mover/leaver automation, access reviews and detections-as-code**,
with an **offline demo mode** that runs with zero credentials.

![Detections firing on the demo org](docs/screenshots/05-detections.svg)

**[See the full walkthrough with screenshots →](docs/walkthrough.md)**, including a live run against a real Okta org.

All people, emails (`@example.test`) and IPs (RFC 5737 ranges) in this repo are fake.

## What this demonstrates

| Area | Where | In one line |
|---|---|---|
| **Joiner / mover / leaver** | [`src/jml.py`](src/jml.py) | Diffs two HR exports and reconciles each person against Okta's *current* state, so runs are idempotent and resumable. Leavers are suspended, sessions and OAuth tokens revoked, groups removed (and recorded), and manual off-Okta steps flagged. |
| **RBAC as code** | [`config/role_map.yaml`](config/role_map.yaml) | Department and title decide group membership. Unknown department means baseline only (fail closed). Groups outside the model are never touched for movers. |
| **Access review** | [`src/access_review.py`](src/access_review.py) | CSV + Markdown report: no MFA, weak (SMS-only) MFA, admin roles, inactive users, users in no groups, suspended users still in groups, with recommended actions. |
| **Detections as code** | [`src/detections/`](src/detections/) | Three correlation rules over the Okta System Log, each with severity, MITRE ATT&CK mapping, false-positive notes and a runbook link. Alerts are JSON. Tested with true positives *and* near misses. |
| **Incident response** | [`docs/ir_runbook.md`](docs/ir_runbook.md) | Compromised-account runbook plus one playbook per rule, a blameless [write-up template](docs/incident_writeup_template.md) and a [simulated example](docs/example_incident_writeup.md). |
| **Secure automation** | [`src/okta_client.py`](src/okta_client.py), [`src/okta_auth.py`](src/okta_auth.py) | Dry-run by default, an org allowlist guard, OAuth 2.0 service app with `private_key_jwt` and least-privilege scopes, secret masking, rate-limit handling, an append-only audit log. |

## Architecture

```mermaid
flowchart LR
    HRIS["HRIS export (CSV)"] --> JML["JML automation"]
    RBAC["role_map.yaml"] --> JML
    JML -->|"dry-run / --apply"| OKTA[("Okta test org<br/>or demo fixtures")]
    JML --> AUDIT["audit.jsonl"]
    OKTA --> AR["Access review"] --> REPORT["report .md / .csv"]
    OKTA -->|"System Log"| DET["Detections"] --> ALERTS["alerts.json"] --> RUNBOOK["IR runbook"]
```

More detail, including the safety layers and the OAuth flow: [docs/architecture.md](docs/architecture.md).

## Quick start (offline demo, no credentials)

Needs Python 3.11 or newer.

```bash
git clone https://github.com/RojMacar24/corporate-identity-lab.git
cd corporate-identity-lab
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python tasks.py install
python tasks.py test
python tasks.py demo               # --step: wait for Enter between steps; --pace: print slowly
```

`tasks.py demo` resets the demo org and runs: seed dry-run → JML dry-run → JML apply + audit
log → JML apply again (no changes: idempotent) → access review → detections → the simulated
incident write-up. Reports land in `out/`.

| Command | What it does |
|---|---|
| `python -m src.seed_users [--apply]` | Create the starting users and groups from `data/hris.csv` |
| `python -m src.jml [--apply]` | Joiner / mover / leaver from `data/hris.csv` → `data/hris_next.csv` |
| `python -m src.access_review [--inactive-days 30]` | Access review report (read-only) |
| `python -m src.detections.runner --source api\|file\|demo` | Run the detections and write `out/alerts.json` |
| `python -m src.okta_auth keygen` / `check` | Make the service app key pair / read-only connection test |
| `python tasks.py check` | Pre-publish checks (tests, secret scan, private files, file list) |

Add `--demo` to any of them to run offline against the fixtures.

## Live setup (your own Okta test org)

Use a personal test org only: an [Okta Integrator Free Plan](https://developer.okta.com/signup/) org or a trial org. **Never a production tenant.**

1. `cp .env.example .env` and set `OKTA_ORG_URL` and `OKTA_ALLOWED_ORG` (the same host, no `https://`).
2. `python -m src.okta_auth keygen` creates `private/okta_service_app.jwk.json` (gitignored) and prints the **public** key.
3. In the Admin Console: **Applications → Create App Integration → API Services**. Then:
   - **General → Client Credentials**: choose *Public key / Private key*, **Add key**, paste the public key, Save.
   - **General**: if *Require Demonstrating Proof of Possession (DPoP)* is ticked, untick it (this client doesn't implement DPoP).
   - **Okta API Scopes**: grant `okta.users.read`, `okta.users.manage`, `okta.groups.read`, `okta.groups.manage`, `okta.logs.read`, `okta.roles.read`.
   - **Admin roles**: assign a role, for example *Organization Administrator*. The app can only do what both its scopes **and** its role allow.
4. Put the app's **Client ID** in `.env` as `OKTA_CLIENT_ID`.
5. `python -m src.okta_auth check`: read-only, shows the granted scopes and user/group counts.
6. Run any script **without** `--apply` first and read the plan. Then add `--apply`.

An SSWS API token (`OKTA_API_TOKEN`) also works as a fallback, but the service app is preferred:
a token carries all the rights of the admin who created it, while the service app gets only
the scopes granted to it, and its private key never leaves your machine.

To see the detections fire on real events, follow the [attack simulation checklist](docs/attack_simulation_checklist.md):
ordinary manual actions in your own org, no automation.

## Safety design

- **Dry-run by default.** Nothing changes without `--apply`. Dry-runs even request read-only OAuth scopes.
- **Allowlist guard.** Writes are refused unless `OKTA_ALLOWED_ORG` exactly matches the org host.
  It's checked up front by each script and again inside every client write method (defense in depth).
- **No deletes.** There is no delete-user code path. Leavers are suspended (or deactivated if never active).
- **Idempotent.** JML reconciles against Okta's current state. A second run reports "already in sync"
  and makes no changes, and a failed run can simply be run again.
- **Audit log.** Every planned or applied action goes to `out/audit.jsonl` (JSON Lines), with a run ID,
  the automation's identity as the actor, and the groups a leaver had before removal.
- **Secrets.** Read only from `.env` / `private/` (gitignored), masked in logs, never sent to a host
  other than the org, private key file created owner-only. Reports and alerts hide any login that
  isn't a fake `@example.test` one.
- **Fake data only.** The HRIS loader rejects any email outside `@example.test`.
- **Tests never touch the network.** A test fixture blocks real HTTP calls; CI needs no secrets.

## Detections

| Rule | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| MFA reset followed by sign-in or new device | `user.mfa.factor.deactivate` / `reset_all`, then a sign-in, new factor or new device for the same user within 30 min | high | T1556.006, T1098.005 |
| New admin role granted | `user.account.privilege.grant`, `group.privilege.grant`, `iam.resourceset.bindings.add` | medium (high for Super/Org Admin or self-grant) | T1098.003 |
| Failed sign-ins followed by a success | ≥5 failed `user.session.start` then a success for the same user within 10 min | high | T1110.001, T1078.004 |

`python -m src.detections.runner --list-rules` prints the full metadata. Each alert links to its
section of the [IR runbook](docs/ir_runbook.md).

## Screenshots

The [walkthrough](docs/walkthrough.md) explains every screenshot. A few highlights:

| JML dry-run: HR changes become a plan | Re-running changes nothing |
|---|---|
| ![JML dry-run](docs/screenshots/01-jml-dry-run.svg) | ![Idempotent re-run](docs/screenshots/03-jml-rerun-idempotent.svg) |
| **The result in a real Okta org** | **Okta's System Log: the service app made the changes** |
| ![Okta people](docs/screenshots/okta-01-people.png) | ![Okta System Log](docs/screenshots/okta-03-system-log-jml-changes.png) |

Terminal screenshots are generated from real command output by `demo/make_screenshots.py`.
Okta screenshots come from my own trial org (fake users only, IP address blacked out), following
the redaction rules in [docs/screenshots/README.md](docs/screenshots/README.md).

## Limitations

- **A lab, not production.** It runs against a personal test org with synthetic users. It has not
  been run in a company environment, and there are no real-world metrics here.
- **Live mode** has been run against my own Okta trial org with the OAuth service app: the
  read-only `check`, seed (dry-run, then `--apply`), JML (dry-run, `--apply`, then a re-run that
  planned 0 changes), the access review and the detections over the live System Log. Everything
  is also covered by tests with mocked HTTP responses.
- **Admin role check needs more rights.** With the *Organization Administrator* role, my org
  answered 403 when listing users' admin role assignments, so the access review reports that check
  as "not available" and runs the rest. Granting *Super Administrator* would fix it but breaks least
  privilege; a custom admin role limited to viewing admin assignments is the better fix where
  custom roles are available. Free and trial orgs can also lack other features (for example, the
  Okta Workflows active-flow cap).
- **Detections run on demand** over a bounded time window, not on a live stream. A pattern that
  starts just before the window can be missed. In production this logic would run in a SIEM on
  streamed System Log events.
- **Event types differ between orgs.** In Okta Identity Engine orgs, failed sign-ins can be logged
  as other authentication events; the attack simulation checklist shows how to check and tune.
- **API usage:** the access review makes three API calls per user, which is fine for a lab but
  would need batching and concurrency limits at scale.
- **DPoP** (proof-of-possession tokens) isn't implemented; the service app must have it turned off.
- **Okta Workflows:** documented as a click-by-click [checklist](docs/okta_workflows_checklist.md), not exported flows.

## Repository layout

```
config/role_map.yaml        RBAC model (department/title -> groups)
data/hris*.csv              fake HRIS exports (before / after)
demo/build_fixtures.py      generates demo/fixtures/*.json (the offline Okta org)
demo/demo.tape              VHS script for the demo GIF and screenshots
docs/                       architecture, runbook, checklists, write-ups, build log
src/                        okta_client, okta_auth, seed_users, jml, access_review, detections/
tests/                      pytest suite (no network)
tasks.py                    install / test / demo / record / check
```

## About

Built with [Claude Code](https://claude.com/claude-code) and reviewed by me. The design decisions
and the reasons for them are in [docs/BUILD_LOG.md](docs/BUILD_LOG.md).

Licensed under the [MIT License](LICENSE). Security issues: see [SECURITY.md](SECURITY.md).
