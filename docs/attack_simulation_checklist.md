# Attack simulation checklist (manual, own test org only)

Ordinary actions you perform **by hand** in **your own Okta test org** to create the System Log
events the detections look for. Then run the detections against the live log and check they fire.

**Rules for this checklist**
- Only your own test org, and only a test user you created for this. Never a real person's account.
- No scripts, no automation, no password lists. Every step is a normal click or sign-in.
- Undo every change at the end (cleanup section).

## 0. Set up a test user (once)

1. Admin Console → **Directory → People → Add person**.
2. First/last name `Sim` / `User`, username and primary email `sim.user@example.test`.
3. **Password:** *Set by admin*. Choose a password and untick *User must change password on first login*.
   (`example.test` can't receive email, so you set the password yourself.)
4. Save. Sign in as this user once in a **private browser window** and enroll an authenticator
   you control (for example Okta Verify or an authenticator app on your phone).
5. Note your password policy's lockout limit (**Security → Authenticators → Password → Edit policy**).
   In step 1 below, stay **below** that number of failed attempts.

## 1. Failed sign-ins, then a success (Rule 3)

1. In a private window, open your org's sign-in page.
2. Sign in as `sim.user@example.test` with a **wrong** password 5 or 6 times (below the lockout limit).
3. Within 10 minutes, sign in with the **right** password.

Expected events: several `user.session.start` with `outcome.result = FAILURE`, then one with `SUCCESS`.

> Identity Engine note: depending on your org's sign-in flow, failed password checks may also
> (or instead) be logged as other authentication events. Check **Reports → System Log** for what
> your org produced, and if it's different, add that event type to Rule 3's `event_types`.
> Write down what you found. It's a good example of tuning a detection to real data.

## 2. New admin role (Rule 2)

1. Admin Console → **Security → Administrators → Add administrator**.
2. Choose `sim.user@example.test` and a low-risk role (for example *Help Desk Administrator*
   or *Read-only Administrator*). Save.

Expected event: `user.account.privilege.grant` (custom roles log `iam.resourceset.bindings.add`).

## 3. MFA reset, then sign-in or new factor (Rule 1)

1. Admin Console → **Directory → People → Sim User → Reset Multifactor** (reset all).
2. Within 30 minutes, sign in as `sim.user@example.test` in a private window (ideally another
   browser or your phone) and enroll an authenticator again when asked.

Expected events: `user.mfa.factor.reset_all` (or `user.mfa.factor.deactivate`), then
`user.session.start` (SUCCESS) and `user.mfa.factor.activate`.

## 4. New-device sign-in signals (optional)

Sign in as the test user from a device or browser it hasn't used before (for example your phone).
In the System Log, open the `user.session.start` event and look at
`debugContext.debugData.behaviors` for values like `New Device=POSITIVE`. Behavior detection
settings are under **Security → Behavior Detection**.

## 5. Run the detections against the live log

```
python -m src.okta_auth check                               # read-only connection test
python -m src.detections.runner --source api --hours 2
```

You should see one alert per rule. Take screenshots (see [screenshots/README.md](screenshots/README.md)):
the System Log showing the events, and the terminal output. Blur the org URL.

## 6. Clean up

- **Security → Administrators**: remove the role from `sim.user@example.test` (logs `user.account.privilege.revoke`).
- **Directory → People → Sim User**: Deactivate (or keep it for the next practice run).
- Remove the authenticator enrollment from your phone if you won't reuse it.

## What each step proves

| Step | Rule | What you can say in an interview |
|---|---|---|
| 1 | Failed sign-ins → success | "I generated real failures in my org, confirmed the event types, and the rule fired." |
| 2 | New admin role | "Privilege changes are alerted on, including who granted them." |
| 3 | MFA reset → sign-in | "This is the help-desk social-engineering pattern; the rule catches the reset plus the attacker's first sign-in." |
