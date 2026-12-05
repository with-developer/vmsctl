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
- The fleet server applies it to a result before indexing it, and its pages give every row of a built-in control the
  rules' titles and severity as they read it, so a row indexed before this change, or of a host that stopped reporting,
  is described the same way. The stored result stays as it came. The comparison of two scans applies it too.
- The scan CSV, `vmsctl report` and `vmsctl diff` apply it to the results they read.
- The server uses the rules it was built with, as for fix text: a host on an older release shows the titles of the
  server's release.

## Consequences

- One host cannot retitle a built-in control, or change its severity, on the fleet's pages or in a report.
- The order of what to fix first weighs the severity of the indexed rows: a row indexed before this change counts with
  the severity its host sent until the host scans again.
- A control the server's rules do not have under a built-in profile keeps the result's title and severity: it may come
  from a newer release, and there is nothing to put in its place. Its fix is never shown (ADR 0021).
- The evidence of one host's result (its checks, in the host page and under a host on the remediation page) shows that
  result as it came, check titles included.
- A server built without its rules (`Content` nil, only in tests) shows what results say, as before.
