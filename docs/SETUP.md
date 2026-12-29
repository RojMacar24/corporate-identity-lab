# Setup

Two ways to run the lab:

1. [**Offline demo**](#1-offline-demo-no-credentials): fake Okta org, no account, no network.
2. [**Your own Okta test org**](#2-your-own-okta-test-org): the same scripts against a real org.

## 1. Offline demo (no credentials)

Needs Python 3.11 or newer.

```bash
git clone https://github.com/RojMacar24/okta-identity-security.git
cd okta-identity-security
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python tasks.py install
python tasks.py test
python tasks.py demo               # --step: wait for Enter between steps; --pace: print slowly
```

`tasks.py demo` resets the demo org, then runs: seed dry-run → JML dry-run → JML apply and audit log →
JML apply again (0 changes) → access review → detections → the simulated incident write-up.
Reports land in `out/`.

### Commands

Add `--demo` to any command to run it offline against the fake org.

| Command | What it does |
|---|---|
| `python -m src.seed_users [--apply]` | Create the starting users and groups from `data/hris.csv` |
| `python -m src.jml [--apply]` | Joiner / mover / leaver from `data/hris.csv` → `data/hris_next.csv` |
| `python -m src.access_review [--inactive-days 30]` | Access review report (read-only) |
| `python -m src.detections.runner --source api\|file\|demo [--hours 24]` | Run the detections, write `out/alerts.json` |
| `python -m src.detections.runner --list-rules` | Print each rule's metadata |
| `python -m src.okta_auth keygen` | Make the service app's key pair |
| `python -m src.okta_auth check` | Read-only connection test against the live org |
| `python tasks.py check` | Pre-publish checks: tests, secret scan, private files, file list |
| `python demo/make_screenshots.py [--live]` | Regenerate the terminal screenshots in `docs/screenshots/` |
| `python demo/make_demo_gif.py` | Rebuild `docs/demo.gif` (needs `pip install pillow`) |

## 2. Your own Okta test org

Use a personal test org only: an [Okta Integrator Free Plan](https://developer.okta.com/signup/) org or a trial
org. **Never a production tenant.**

### Settings

```bash
cp .env.example .env
```

Set `OKTA_ORG_URL` (for example `https://your-test-org.okta.com`) and `OKTA_ALLOWED_ORG` (the same host, without
`https://`). `.env` is gitignored. Writes are refused unless the two match exactly.

### The service app

1. Make the key pair:
   ```bash
   python -m src.okta_auth keygen
   ```
   This saves the private key to `private/okta_service_app.jwk.json` (gitignored, readable only by you) and prints
   the **public** key. Each computer you use gets its own key: run `keygen` there and add its public key in step 3.
2. In the Okta Admin Console: **Applications → Applications → Create App Integration → API Services**.
   Choose *Use Okta-generated client ID*.
3. **General → Client Credentials → Edit:** choose *Public key / Private key*, click **Add key**, paste the public
   key, then **Done** and **Save**.
4. **General:** if *Require Demonstrating Proof of Possession (DPoP) header in token requests* is ticked, untick it
   and Save. This client doesn't implement DPoP.
5. **Okta API Scopes:** click **Grant** on `okta.users.read`, `okta.users.manage`, `okta.groups.read`,
   `okta.groups.manage`, `okta.logs.read` and `okta.roles.read`.
6. **Admin roles → Edit assignments:** assign *Organization Administrator*. The app can only do what both its
   scopes **and** its role allow.
7. Copy the **Client ID** with the copy button next to it (don't retype it) and put it in `.env` as `OKTA_CLIENT_ID`.

Check the connection. It's read-only:

```bash
python -m src.okta_auth check
```

You should see the four read scopes listed and `[ok] connection works`.

### Run it

Always run without `--apply` first, read the plan, then apply:

```bash
python -m src.seed_users              # plan: 8 groups, 10 users, 22 memberships
python -m src.seed_users --apply
python -m src.jml                     # plan: 2 joiners, 2 movers, 2 leavers
python -m src.jml --apply
python -m src.jml                     # again: 0 changes planned
python -m src.access_review
python -m src.detections.runner --source api --hours 24
```

To see the detections fire on real events, follow the [attack simulation checklist](attack_simulation_checklist.md):
ordinary manual actions in your own org, no automation.

### If the check fails

| Error | What it means | Fix |
|---|---|---|
| `invalid_client` … `Invalid value for 'client_id'` | Okta doesn't know that client ID | Copy it again with the copy button; it's easy to mistype |
| `invalid_client` … signature | The key in `private/` doesn't match a public key on the app | Add the public key printed by `keygen` (the `kid` must match) |
| `invalid_dpop_proof` | The app requires DPoP | Untick DPoP on the General tab (step 4) |
| `consent_required` | No scope has been granted yet | Grant the six scopes (step 5) |
| `invalid_scope` | A requested scope isn't granted | Grant the scope named in the message |
| HTTP 403 on an API call | The app's admin role doesn't allow that call | Check the role (step 6). With Org Admin, listing admin role assignments returns 403; the access review reports that check as "not available" |

### API token instead (fallback)

An SSWS API token (**Security → API → Tokens**) in `OKTA_API_TOKEN` also works when `OKTA_CLIENT_ID` is empty.
The service app is preferred: a token carries every right of the admin who created it, while the service app
gets only the scopes granted to it, and its private key never leaves your machine.

### Cleaning up

- Remove the lab's users and groups in the Admin Console (**Directory → People** and **Directory → Groups**).
- When you retire a computer, deactivate and then delete its public key on the app (**General → Public Keys**).
- Revoke any API token you no longer use (**Security → API → Tokens**).
