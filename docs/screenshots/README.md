# Screenshots

## Terminal screenshots (generated)

`demo/demo.tape` (VHS) records `python tasks.py demo --pace` and saves these automatically:

| File | Shows |
|---|---|
| `01-jml-dry-run.png` | JML dry-run: joiners, movers, leavers planned, nothing changed |
| `02-jml-apply-audit.png` | JML apply against the demo org, plus the audit log entries |
| `03-access-review.png` | Access review findings |
| `04-detections.png` | The three detections firing |
| `05-pytest.png` | The test suite passing |

## Okta console screenshots (take these yourself)

Take them in **your own test org**, after a live run. Use exactly these filenames:

| File | What to capture |
|---|---|
| `okta-01-users-groups.png` | Directory → People (the fake `@example.test` users) or Directory → Groups |
| `okta-02-group-membership-after-jml.png` | A group's members after a live JML `--apply` (for example a mover's new department group) |
| `okta-03-system-log-simulated-events.png` | Reports → System Log filtered to the events from the attack simulation checklist |
| `okta-04-workflows-canvas.png` | The joiner flow in Okta Workflows (see `docs/okta_workflows_checklist.md`) |
| `okta-05-service-app-scopes.png` | The service app's **Okta API Scopes** tab: only the 6 granted scopes, showing least privilege |

## Redaction rules (before committing any screenshot)

- **Org URL / subdomain:** blur it everywhere (address bar, page header, tab title).
- **Real emails:** blur your own admin account and any address that isn't `@example.test`.
- **IDs:** blur client IDs, user IDs (`00u…`), app IDs (`0oa…`) and key IDs.
- **Anything secret:** never screenshot an API token, client secret or private key, even blurred.
  If one was ever on screen, rotate it.
- Only fake users should be visible. Crop out browser bookmarks, other tabs and notifications.
- Check the **filename** too: no org names, no real names.
- On a Mac, `Cmd + Shift + 4` takes an area screenshot; open it in Preview → Markup to blur or box out details.
