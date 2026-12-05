# 0022. A built-in control's titles and severity come from the rules

- Status: Accepted
- Date: 2026-12-05

## Context

ADR 0018 and 0019 made the fix text of a built-in check the rules' own, so that a result cannot put its words in the
project's mouth. The titles and the severity of a built-in control, and of a built-in check, still came from each
result:

- The fleet server indexed them as the result said, and its pages pick one title for a control across hosts. A host
  that sent "U-01" with a title of its own retitled the control on the overview, the remediation page, the control list
  and the matrix, for every reader of the fleet. Its severity entered the order of what to fix first.
- `vmsctl report` and the server's scan CSV took the first result's titles for a control shared by many hosts.

A result names a built-in control; it does not describe it.

## Decision

- `output.TrustTitles` replaces, for every control of a profile the rules have and every check they have a rule for, the
  titles (English and Korean) and the severity with the rules' own. A policy pack's controls and checks keep the
  result's.
- The fleet server applies it to a result before indexing it; the stored result stays as it came, and the evidence view,
  which shows one host's result, is unchanged. The scan CSV and `vmsctl report` apply it with `TrustFixes`.
- The server uses the rules it was built with, as for fix text: a host on an older release shows the titles of the
  server's release.

## Consequences

- One host cannot retitle a built-in control, or change its severity, on the fleet's pages or in a report.
- Results indexed before this change keep the titles they came with until their host scans again; the pages read the
  latest scan of each host, so they turn over with the next scans. No migration.
- A server built without its rules (`Content` nil, only in tests) indexes what results say, as before.
