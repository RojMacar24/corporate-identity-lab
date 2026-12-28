# Build log

Running checklist for building this lab, plus the design decisions and assumptions made along
the way. Built with Claude Code and reviewed by the repo owner.

## Checklist

### Block 1: setup, Okta client, seed data, tests
- [x] Repo hygiene first: `.gitignore` (private files, `.env`, `out/`), `.env.example`, MIT `LICENSE`, `SECURITY.md`
- [x] Checked current Okta API docs (users, lifecycle, sessions, factors, role assignments, groups, System Log, rate limits, event types)
- [x] `src/okta_client.py`: live client (pagination, 429 handling, errors), allowlist guard, secret masking, offline `FixtureClient`
- [x] `config/role_map.yaml` (RBAC model), `data/hris.csv` + `data/hris_next.csv` (fake HRIS)
- [x] `demo/build_fixtures.py` -> `demo/fixtures/*.json` (synthetic org + System Log)
- [x] `src/seed_users.py` (dry-run default, idempotent)
- [x] Tests: guard, masking, pagination, rate limits, errors, fixture client, seed (44 passing)

### Block 2: JML automation
- [x] `src/jml.py`: HRIS diff, joiner/mover/leaver, JSONL audit log, notification (Slack webhook optional, prints otherwise)
- [x] Tests: each path, idempotency, partial-failure resume, dry-run, allowlist, notification (61 passing)
- [x] Demo check: apply twice -> second run reports "Changes applied: 0, already in sync: 6"
- [x] Live auth: OAuth 2.0 service app with `private_key_jwt` (`src/okta_auth.py`, `keygen` + `check` commands); API token kept as a fallback (77 passing)
- [x] Live checkpoint: read-only `check`, then seed + JML dry-runs against the test org; `--apply` only after review

### Block 3: access review
- [x] `src/access_review.py`: CSV + Markdown report with recommended actions (no MFA, SMS-only MFA, admin roles,
      inactive, no groups, suspended with groups); degrades gracefully on 401/403
- [x] Tests: every check on the demo org, after-JML state, thresholds, masking, 403 handling (14 tests)

### Block 4: detections
- [x] Checked the event types against Okta's Event Types reference
- [x] `src/detections/`: 3 rules with metadata (severity, MITRE, false positives, runbook link), runner (api / file / demo), JSON alerts
- [x] Tests: true positives and near misses per rule, metadata, runbook anchors exist, stable alert IDs, runner sources (38 tests)

### Block 5: demo mode and docs
- [x] IR runbook (with one playbook per rule), attack simulation checklist, Workflows checklist,
      incident template + SIMULATED example, architecture (Mermaid), screenshots guide

### Block 6: showcase and publish prep
- [x] `tasks.py demo [--pace]`, `record`, `check`; `demo/demo.tape` (VHS)
- [x] README, CI workflow (Ubuntu + Windows, Python 3.11 + 3.12, no secrets), pre-publish checks (129 tests passing)
- [x] Screenshots: terminal images generated from real output (`demo/make_screenshots.py`), Okta console
      screenshots from the live run (IP redacted), explained in `docs/walkthrough.md`
- [x] Demo GIF: `demo/make_demo_gif.py` draws it from real command output plus the Okta screenshots
      (Pillow), so VHS isn't needed; README restructured around it, live setup moved to `docs/SETUP.md`
- [x] Live run against the test org (OAuth service app, new key pair after moving to a new machine):
      seed apply (8 groups, 10 users, 22 memberships, 0 errors), JML apply (19 changes, 0 errors),
      JML re-run planned 0 changes, access review, detections over the live System Log (0 alerts, as expected)
- [ ] Attack simulation checklist in the test org, then detections against the live log

## Design decisions

| Decision | Why |
|---|---|
| Dry-run is the default; `--apply` is required for changes | A mistyped command can't change anything. You review the plan, then apply it. |
| Allowlist guard (`OKTA_ALLOWED_ORG` must exactly equal the org host) inside every write method, and checked again up front by scripts | Even if `.env` is pointed at the wrong tenant, nothing gets written. It's enforced in the client too, so a future script that forgets the check is still safe (defense in depth). Exact match, so suffix or lookalike hosts don't pass. |
| No `delete_user` method exists | Leavers are suspended or deactivated. That's reversible and keeps their history for investigations. |
| Token only from `.env`, hidden from `repr()`, masked in logs | Keeps it out of shell history, tracebacks, terminal recordings and screenshots. |
| Pagination only follows `next` links to the same host | The `SSWS` token header must never be sent to another host. |
| 429s honour `Retry-After` / `X-Rate-Limit-Reset` (capped at 60s); only GETs are retried on 5xx and network errors | A 429 means the request wasn't processed, so it's safe to retry. A POST that timed out might have worked, so blindly retrying it could double-apply. |
| System Log queries are always bounded (`since` + `until`) | Okta's polling mode (no `until`) returns a `next` link forever. |
| HRIS loader refuses any email outside `@example.test` | Real people can't be fed into the automation by accident. |
| Unknown department -> baseline access only, plus a warning | Fail closed: never guess at access. |
| New users are created `STAGED` (`activate=false`) | Sends no activation emails. In a real company, activation would happen on the start date. |
| Offline `FixtureClient` has the same interface as the live client | Everything can be demoed and tested with zero credentials. It mimics real Okta rules (e.g. only ACTIVE users can be suspended). |
| Fixtures are generated by `demo/build_fixtures.py`, not hand-edited | IDs stay consistent across files, and each scenario (true positive or near miss) is documented in code. |
| JML diffs HRIS by `employee_id`, then reconciles each person against live Okta state | Names and emails change; employee IDs don't. Comparing against what Okta has now (not just the CSV diff) is what makes re-runs no-ops and lets a failed run be resumed. |
| Movers only add/remove groups listed in `role_map.yaml`; other groups are flagged for review | Automation must not silently undo a human-approved exception, but access creep still gets surfaced. |
| Leaver order: suspend -> clear sessions + OAuth tokens -> snapshot groups -> remove groups -> manual checklist | Lock the door first, then end live sessions, then clean up. The group snapshot makes an HR mistake reversible. |
| Suspended/deprovisioned rehires are never re-enabled automatically | Reactivating a locked account is a human decision. |
| Audit actor is the automation's identity (`corporate-identity-lab/jml`), not the OS user | Mirrors a service account in production, and keeps personal usernames out of logs and screenshots. |
| A failed write is logged and the run continues | One bad user shouldn't block everyone else; the next run picks up only what's missing. |
| Live auth uses an OAuth 2.0 service app (client credentials + `private_key_jwt`) instead of an API token | An API token carries the full rights of the admin who made it. A service app gets only the scopes granted to it, and its effective rights are the overlap of those scopes and its admin role. The private key never leaves the machine; only a signed, 5-minute assertion is sent. |
| Dry-runs request read-only scopes; `--apply` requests `manage` scopes | Even if a bug tried to write during a dry-run, the access token itself can't. |
| Access tokens are cached and refreshed 60s before expiry; a 401 triggers one refresh + retry | Okta access tokens last 1 hour; long runs shouldn't fail halfway. |
| Each machine gets its own key pair (the `kid` in the JWT header picks the key); keys are rotated, not copied | Moving to a new machine is a key rotation: add the new public key in Okta, confirm it works, then deactivate the old one. Done once already (Windows PC -> Mac). |
| The private key file is created owner-only (`0600`) | Like an SSH key: other accounts on the same computer can't read it. |
| DPoP is not implemented | Keeps the client small. The service app must have "Require DPoP" turned off; the token error explains this if it's on. |
| Access review measures inactivity from the fixture snapshot time in demo mode | Demo output stays the same every day; live runs use the current time. |
| STAGED users aren't flagged for missing MFA or inactivity | They haven't activated yet, so they can't have enrolled MFA or signed in. Flagging them is noise. |
| Access review stops calling an endpoint after its first 401/403 | A missing scope or plan feature marks that check "not available" instead of failing the report or burning rate limit. |
| Reports and alerts mask any login that isn't `@example.test` | Live runs include the real admin account; masking keeps it out of files, screenshots and recordings. |
| Detection windows are per event, not fixed buckets | "5 failures within 10 minutes before a success" can't be dodged by straddling a bucket boundary. A success resets the failure count. |
| Alert IDs are a hash of the rule and its evidence event IDs | Re-running over the same events gives the same IDs, so a SIEM or SOAR can de-duplicate. |
| Detections use rule-level `event_types` to build the System Log API filter | Fewer events per query means fewer pages and fewer rate-limit hits. |
| Every rule links to a runbook heading, and a test checks the heading exists | An alert should never point an analyst to a broken link. |
| `tasks.py check` reads private words to look for from a gitignored denylist | Listing your real name or employer in a public script would publish them. |

## Okta API notes (checked 2026-12, developer.okta.com)

Learned from the live run:
- Token errors seen while setting up the service app, in order: `invalid_client` (client ID typo),
  `invalid_dpop_proof` (DPoP required by default on the new app), `consent_required` (no scopes granted
  yet). Each now has a plain-English hint in `src/okta_auth.py`.
- With the *Organization Administrator* role, `GET /api/v1/users/{id}/roles` returned 403 for every
  user, even with `okta.roles.read` granted. The access review marks the admin-role check "not available".
- Seeded users are STAGED, so JML deactivates (rather than suspends) them as leavers: Okta only
  suspends ACTIVE users.

- Rate limits: `X-Rate-Limit-Limit`, `-Remaining`, `-Reset` (UTC epoch seconds); HTTP 429 when exceeded.
  Okta's docs don't promise a `Retry-After` header; the client uses it if present, otherwise `X-Rate-Limit-Reset`.
- System Log: follow the `Link: rel="next"` header; don't build cursors or since/until windows yourself.
  Bounded queries (`since` + `until`) end; polling queries never do.
- `DELETE /api/v1/users/{id}/sessions?oauthTokens=true` also revokes OIDC/OAuth tokens.
- `POST /api/v1/users/{id}/lifecycle/suspend` only works for ACTIVE users.
- Event types used by the detections: `user.mfa.factor.deactivate`, `user.mfa.factor.reset_all`,
  `user.session.start`, `user.account.privilege.grant`, `group.privilege.grant`,
  `iam.resourceset.bindings.add`, `device.enrollment.create`, `device.user.add`.
