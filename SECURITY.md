# Security

This is a **demo / learning project**. It is meant to run against a personal Okta test org
(Integrator Free Plan) or fully offline in demo mode. It is not production software and has no
production deployments.

## Reporting an issue

If you find a security problem (for example, a way the allowlist guard or secret masking could be
bypassed), please open a GitHub issue. Do not include real tokens, org URLs or personal data in
the issue.

## Design notes

- Every script that changes anything defaults to dry-run and needs `--apply`.
- Writes are refused unless the org host exactly matches `OKTA_ALLOWED_ORG`.
- The API token is read only from `.env` (gitignored) and is masked in all log output.
- There is no code path that deletes users.
