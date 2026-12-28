# Incident write-up: [short title]

> **Blameless:** this review is about how our systems and processes allowed the incident,
> not about who made a mistake. People acted on the information they had at the time.

| Field | Value |
|---|---|
| Incident ID | [ID] |
| Status | [Open / Contained / Resolved] |
| Severity | [Low / Medium / High / Critical], with one line on why |
| Detected by | [alert / rule ID / person] |
| Incident lead | [name or role] |
| Date of this write-up | [YYYY-MM-DD] |

## Summary

[3 to 5 sentences: what happened, who/what was affected, how it was found, how it was contained,
and the current state. Write it for someone who will only read this section.]

## Impact

- Accounts affected: [list]
- Systems and apps accessed: [list, or "none found"]
- Data accessed or changed: [what is known, and what is not known yet]
- Business impact: [for example: user locked out for N hours]

## Timeline (UTC)

| Time | Event | Source |
|---|---|---|
| [YYYY-MM-DD HH:MM] | [what happened] | [System Log event / ticket / person] |

## Detection

- How was it detected, and how long after it started?
- Did the alert have what the analyst needed (context, runbook link)?
- Were there earlier signals we missed?

## Response

What was done, in order: triage, evidence collected, containment steps, scoping, notifications.
Link to the runbook sections followed and note any steps that were skipped or changed, and why.

## Root cause and contributing factors

- **Root cause:** [the condition that made this possible]
- **Contributing factors:** [process gaps, missing controls, unclear ownership, tooling limits]

## What went well

- [item]

## What could be improved

- [item]

## Action items

| Action | Owner | Due | Status |
|---|---|---|---|
| [specific, testable action] | [team/role] | [date] | [open] |

## Evidence

- [links to exported logs, alert JSON, tickets; never paste secrets or tokens here]
