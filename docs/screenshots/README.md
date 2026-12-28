# Screenshots

All of these are explained in [../walkthrough.md](../walkthrough.md).

## Terminal screenshots (generated)

`python demo/make_screenshots.py` runs each command and saves its real output as an SVG
(add `--live` to also capture the live-org check; the org host is replaced automatically).

| File | Shows |
|---|---|
| `01-jml-dry-run.svg` | JML dry-run: joiners, movers, leavers planned, nothing changed |
| `02-jml-apply-audit.svg` | JML apply against the demo org, plus the audit log entries |
| `03-jml-rerun-idempotent.svg` | The second run plans 0 changes |
| `04-access-review.svg` | Access review findings |
| `05-detections.svg` | The three detections firing |
| `06-tests.svg` | Test results, including the near misses that must not alert |
| `07-live-okta-check.svg` | Live: OAuth service app sign-in with read-only scopes |
| `08-live-jml-rerun.svg` | Live: JML re-run against the real org plans 0 changes |

## Okta console screenshots (taken by hand in my own trial org)

| File | Shows |
|---|---|
| `okta-01-people.png` | Directory → People: the fake users (Staged) and the two leavers (Deactivated) |
| `okta-02-finance-group.png` | Directory → Groups → Finance: the mover and the joiner were added |
| `okta-03-system-log-jml-changes.png` | Reports → System Log: the service app removing group memberships (IP blacked out) |
| `okta-04-service-app-scopes.png` | The service app's granted Okta API scopes |
| `okta-05-service-app-admin-role.png` | The service app's admin role (Organization Administrator) |

## Redaction rules (before committing any screenshot)

- **Org URL / subdomain:** don't capture the address bar; blur it anywhere else it shows.
- **Your own account:** leave out Okta's top-right corner (your name and email).
- **IP addresses and locations:** the System Log shows your real client IP and city. Cover them,
  and don't expand event details in a screenshot.
- **IDs:** leave out client IDs, user IDs (`00u...`), app IDs (`0oa...`) and key IDs.
- **Anything secret:** never screenshot an API token, client secret or private key, even blurred.
  If one was ever on screen, rotate it.
- Only fake `@example.test` users should be visible. Check the **filename** too.
- On a Mac, `Cmd + Shift + 4` captures just the area you drag; Preview → Markup can draw a filled box over details.
