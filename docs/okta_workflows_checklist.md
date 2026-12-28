# Okta Workflows checklist: build JML by hand (no code)

This repo does JML in Python. This checklist rebuilds the same three flows in **Okta Workflows**,
Okta's no-code automation tool, so you can compare the two approaches. You build these by hand
in your own test org.

> **Plan limits:** Okta's free Integrator plan includes Workflows with a small cap on active
> flows (5 when this was written), and trial orgs can differ. Check what your org shows in the
> Workflows console before you start. Three flows fit inside a cap of 5. Card and menu names
> below can change between Okta releases, so pick the closest match if a name differs.

## 0. Before you start

- [ ] Admin Console → **Workflow → Workflows console** opens (if it's missing, your plan doesn't include it: note that in the README).
- [ ] In the Workflows console, **Connections → New Connection → Okta**: connect it to your org.
- [ ] Create a folder named `corporate-identity-lab`.
- [ ] Create a **Table** named `role_map` with columns `department` and `group_name`.
      Add one row per line of `config/role_map.yaml` (Engineering → Engineering, Sales → Sales, …).
      This is the same RBAC-as-code idea, stored where Workflows can read it.
- [ ] Create the groups if they don't exist (or run `python -m src.seed_users --apply`).

## 1. Joiner flow

Goal: when a user is activated, add them to `All-Staff` and their department's group.

1. **New Flow** → name it `JML - Joiner`.
2. Event card: **Okta → User Activated**.
3. **Okta → Read User**: input the user ID from the event; output `Department`.
4. **Tables → Search Rows** on `role_map` where `department` equals the user's department.
5. **Branching → If/Else**: if no row was found, send yourself a notification (or a Compose
   text card) saying "unknown department, baseline only". This is the **fail-closed** rule, same as the Python.
6. **Okta → Add User to Group** twice: `All-Staff`, then the group from the table row.
7. Save, then turn the flow **On**.

Test: activate a test user with `department = Sales`. Check **Flow History** (green checks on
every card) and confirm the user is in `All-Staff` and `Sales`.

## 2. Mover flow

Goal: when a user's department changes, swap their department group.

1. **New Flow** → `JML - Mover`.
2. Event card: **Okta → User Okta Profile Updated**.
3. Check whether `department` is among the changed attributes. If the event doesn't give you
   the old value, read the user's current groups instead (**Okta → List Groups Assigned to User**)
   and compare them with the table.
4. **Okta → Remove User from Group** for the old department group (only groups listed in the
   table: never touch manually granted groups, same rule as `jml.py`).
5. **Okta → Add User to Group** for the new department group.

Test: change a test user's `department` from Sales to Finance in their profile. Check Flow History
and the user's groups.

## 3. Leaver flow

Goal: when a user is suspended or deactivated, clear sessions and remove group memberships.

1. **New Flow** → `JML - Leaver`.
2. Event card: **Okta → User Suspended** (make a copy of the flow for **User Deactivated** if you have room under the cap).
3. **Okta → Clear User Sessions** (include OAuth tokens if the card offers it).
4. **Okta → List Groups Assigned to User** → for each group (a helper flow with **List → For Each**),
   **Okta → Remove User from Group**. Skip the built-in `Everyone` group.
5. **Text → Compose** a message listing the removed groups and the manual offboarding items
   from `role_map.yaml` (`outside_okta`), then send it to yourself.

Test: suspend a test user. Check that sessions were cleared (System Log `user.session.clear`)
and the groups are gone.

## 4. Export the flows

- [ ] In the folder menu (⋯) choose **Export**. Save the export file somewhere outside this repo first,
      and open it to check it doesn't contain anything secret. Connection credentials should not be in it,
      but check anyway.
- [ ] If it's clean, you can add it under `docs/workflows/` as a reference.

## 5. Screenshots

- [ ] The joiner flow canvas with all cards visible → `docs/screenshots/okta-04-workflows-canvas.png`
- [ ] Flow History showing a successful run (optional)

Follow the redaction rules in [screenshots/README.md](screenshots/README.md).

## Python vs Workflows: talking points

| | This repo (Python) | Okta Workflows |
|---|---|---|
| Change review | Pull requests, tests, CI | Changes in the UI; exports can be versioned by hand |
| Dry-run | Built in (default) | Not built in; test in a sandbox org |
| Idempotency | Reconciles against current state on every run | Depends on how each flow is built |
| Who maintains it | Engineers | Admins without coding experience |
| Event-driven | No (run on demand / on a schedule) | Yes (fires on Okta events) |
