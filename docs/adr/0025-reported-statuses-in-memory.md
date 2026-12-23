# 0025. What the hosts reported is kept in memory for the trend, and nothing that can change is

- Status: Accepted
- Date: 2026-12-24

## Context

The trend of the pass rate judges each host's latest scan of each day, and compares every scan of the period with the one
before it. On 2,000 hosts with four weeks of daily scans (56,000 scans of 67 controls) it took 4.3 seconds, and 6 with
5,000 waivers kept by the server: it read 3.75 million rows of `scan_controls`, most of them three times, and looked for a
waiver for each that fails. The goal is half a second, with the same numbers (#540).

Measured on that fleet:

| What is read | Time |
|---|---|
| Which scans there are, of which hosts and when (the index `scans_by_host`) | 17 ms |
| The statuses of all controls of those scans | 0.65 s |
| The statuses and the names of the controls | 1.1 s |
| Which of 5,000 waivers fit which of those scans, without the controls | 0.12 s |

So no query that reads the statuses again for each request meets the goal, whatever the index.

## Decision

The server keeps in memory, by scan ID, **what the host reported** in each scan of the trend: a letter for each control
(which also says whether a waiver could cover it), and the names of the controls once for all the scans that have the same.
`Store.Trend` reads **everything else from the database for each answer**, in one read transaction: which scans there are, of
which hosts, received when; which waivers of the server fit which scans; and when each was in force.

It needs no invalidation, because what is kept cannot change:

- the statuses of a stored scan are written once, in the transaction that stores it, and only committed scans are read;
- the ID of a deleted scan is never given to another one ([ADR 0024](0024-scan-ids-kept-by-a-mark.md));
- whether a check of a control is `ERROR` is read from the document in the transaction that stores the scan, or when a later release
  opens the database (`scan_facts_todo`). A scan still on that list is used but not kept.

A prune, a deleted host, a waiver made on the command line, an expiry and a clock that went back therefore show in the next answer
without any code for them. The rule for later changes: **nothing goes into this memory that can change for a stored scan.** A
feature that changes the reported statuses of stored scans has to change this first.

Whether a waiver applies is still decided in one place (ADR 0023): the conditions of `waiverSQL` are named, and the queries of the trend
put the same ones together.

The memory is bounded at 128 MiB (about 700,000 scans). Once a day the scans that are too old for any trend are dropped, and when it is
full, everything the next trend does not use. What does not fit is read for each answer, as before. `vmsctl server` fills it for 30 days in the background when it starts, in small steps that let other
requests in between.

A test keeps the former SQL and compares the two on random fleets: several profiles, images, waivers made, replaced, revoked
and expired, deleted hosts, prunes, several scans in a day, scans received at the same time, a clock that goes back, refused results, another
process on the same file, and a memory that is too small.

## Alternatives considered

The options were argued against by a separate reviewer given only the problem and the measurements. It chose the same one; its conditions (only
committed data, one snapshot, the scans on `scan_facts_todo`, the names counted in the bound, the shared conditions) are in the decision.

- **An index that covers the statuses.** Reading them is over the goal by itself, and the index would hold every control row again. Not chosen.
- **The statuses of each scan stored in a row of their own when it is received.** As fast, also right after a start. But it is a second copy
  that `server verify` has to compare and that a server of an earlier release does not write; an upgrade has to fill it for every
  stored result; and it would have to be kept through 1.x. All of that saves one to two seconds after a start. Not chosen;
  it stays possible, since nothing outside the server's memory depends on this decision.
- **The finished points of past days kept, and dropped when a waiver, a deletion or a prune touches them.** The least to compute. But a
  point is not a calendar day: it is a whole number of days before now, so every request asks for other moments. And each thing that can change
  a past day would need its own rule, also when another process does it. A rule that is missing gives wrong numbers with no sign of it. Not
  chosen.

## Consequences

- On that fleet the 30-day trend takes 0.08 seconds, and 0.28 with 5,000 waivers (`TestLoadReadAPI`). The first one after a start
  takes up to two seconds if it is asked for before the background read is done (6.7 when the file was not in the system's cache).
- No migration, no change to the file or to receiving a result, and the same answers of the API.
- The server uses about 10 MiB more memory for 2,000 hosts and four weeks, and three times that once somebody has looked at 90 days.
- A status edited by hand in the database while the server runs shows in the trend only after a restart. `server verify` reports it, as it does today.
- **To undo:** `Store.Trend` goes back to the SQL that the test keeps.
