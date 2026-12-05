# 0021. A built-in check under a policy pack's control shows its rule's fix

- Status: Accepted (amends [0019](0019-fix-text-trusted-per-check.md))
- Date: 2026-12-05

## Context

ADR 0019 decided fix text per check, and left one gap: in the dashboard's evidence view, a built-in check that a policy
pack's control maps showed no fix at all. The server has no rules for a pack's control, and the scan's own text for a
built-in check is not to be trusted. A pack that maps built-in checks (the example pack does) lost the fix text of
those checks in the dashboard, while the CSV and the report kept the rule's.

## Decision

- `GET /api/v1/checks?ids=...` gives the rules of built-in checks by ID (at most 50; an ID without a rule is left out).
- In the evidence view of a pack's control, the dashboard asks for the rules of the built-in checks the control lists in
  the stored result, and shows their fix. The IDs come from a host's result: the dashboard sends only valid check IDs,
  not a pack's (`x-`), at most 50, so that a made-up ID does not spoil the request.
- The server tells a pack's control from a control a result made up under a built-in profile: only a profile it does not
  have answers 404; a built-in profile without that control answers with rules that list no check, so nothing a scan
  says is shown for it.
- A pack's own check (`x-`) still shows the scan's text, labelled as such.

## Consequences

- The evidence view of a pack's control shows the same fix as the CSV and the report: the rule's.
- The remediation page and the control page of a pack's control still show no fix for its built-in checks; they have
  no stored result at hand to list them. Possible later.

## Note (2026-12-05, the same day)

The "possible later" is done, within this decision: the remediation page and the control page of a pack's control fetch
one stored result, the newest of a still-reporting host that fails the control (of any host when none fails), and show
the rules of the built-in checks the control lists there. Hosts on different versions of a pack may list different
checks; the pages show one host's list. The page of a control a result made up under a built-in profile gets rules with
no checks, as the evidence view does.
