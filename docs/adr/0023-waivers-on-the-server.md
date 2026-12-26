# 0023. Waivers kept by the fleet server and managed in the dashboard

- Status: Accepted (amended by [0028](0028-the-latest-result-of-each-profile.md): an admin token also deletes the results of one profile of a host)
- Date: 2026-12-15

## Context

A waiver accepts a finding for a reason, until a day (ADR 0006 §6). Today a waiver is an entry in `vmsctl.yaml` on the
machine that runs the scan: the host applies it, and its result reaches the fleet server already saying `WAIVED`, with
`originalStatus` and the waiver's reason. Since v1.0.0 the dashboard writes such an entry for a failing control (#434),
but saves nothing: somebody copies it into the file of every host it is for, and it applies from the next scan.

For a fleet that is slow and scattered. Accepting a finding is a decision of the people who read the fleet, taken where
they read it, and what was accepted, by whom and until when is spread over files the server never sees. The ROADMAP lists
waivers kept by the server and managed in the dashboard for 1.1. The compatibility promise already leaves room for them:
the statuses and counts of the read API are the server's verdict, and "a later 1.x release may apply waivers registered on
the server, so that a control a host reported as `FAIL` reads `WAIVED` there", while `GET /api/v1/scans/{id}` always
returns the document the host sent ([compatibility](../compatibility.md#the-server-api)).

What has to hold:

- **A signed result stays verifiable** (ADR 0010): the stored document, its digest and its signature never change.
- **The server's records stay checkable.** `vmsctl server verify` proves today that the statuses the dashboard shows are
  those of the stored documents. A server waiver makes the dashboard show something a document does not say; that must not
  become a way to change what it shows without a trace.
- **No false PASS** (VISION principle 4): a waiver turns a finding into `WAIVED`, never into `PASS`.
- **Server compromise is not fleet compromise** (VISION principle 3, ADR 0014): nothing travels from the server to a host.
- **Roles come with the first feature that writes** (ADR 0015), which named the role for waivers: `admin`.

## Decision

### 1. What a server waiver is

A **control waiver** for **one asset**, bound to what was looked at, as a control waiver in `vmsctl.yaml` is:

- `asset`: one host or one image, by the server's internal ID. The waiver also records the asset's name and host ID when it
  was made. An image waiver covers every tag and digest of that image name.
- `profile`, `control`, and `revision` (the profile revision it was written for). For a policy pack's profile, also
  `digest`. A result whose profile has another revision (or digest) is not covered, so a control whose checks changed is
  not accepted without a look. The dashboard fills these in from the asset's latest result, as the `vmsctl.yaml` panel
  does.
- `reason`: required, one line, at most 500 characters.
- `expires`: required, the last day it applies (UTC), at most 366 days after the day it is made.

It covers a control the host reported as `FAIL` or `MANUAL`, and nothing else. It does not cover `PASS`, `NOT_APPLICABLE`
or `ERROR`, a control that any of its checks reported as `ERROR` (the `vmsctl.yaml` rule for control waivers), or a
control the host already waived. So `FAIL` to `ERROR` stays a regression.

Several assets selected in the dashboard get one waiver each, made in one action and one transaction (all or none). The
waivers share a **batch** ID, so they can be found and revoked together. Hosts added later are not covered: accepting a
finding on a host nobody has looked at is what revision binding exists to prevent, and the dashboard says so where the
waiver is made.

Check waivers and `errors: true` stay in `vmsctl.yaml`. A check waiver crosses controls and profiles, and the server would
have to aggregate controls from checks: it keeps only the checks that did not pass (`scan_checks`), and only the
scanning host aggregates.

### 2. When it applies, and what is stored

The server never writes a verdict into the derived rows. `scan_controls` stays a function of the document, as
`server verify` checks today. It gains only facts read from the document: each scan's profile revisions and pack digests,
and whether a control has an `ERROR` check. A migration backfills them from the stored documents.

The **server's verdict** on a control of a scan, **as of a time T**, is `WAIVED` if a waiver covered it at T: made at or
before T, not revoked by T, and T not after its last day. Otherwise it is the host's status. The read answers compute it
in one place (a view or common query over `scan_controls` and `waivers`), and only three choices of T are used:

- **Now**, for the current state: overview, hosts, control pages, matrix, remediation, a host's current controls, the CSV
  exports and `vmsctl report --server`.
- **The end of the day** (now, for today), for each point of the trend.
- **The scan's receive time**, for anything about one past scan or about a change between scans: a host's history,
  regressions and fixes (on the dashboard and in the webhook), and the previous scan they are compared with.

So creating, revoking or the expiry of a waiver changes the current pages at once, with no job to run. The history keeps
the verdict each scan had when it arrived; making a waiver today does not rewrite last month. "Failing since" counts the
host's own statuses, so a control whose waiver ends shows how long it has really failed.

### 3. Who manages them

- A new token scope, **`admin`** (prefix `hlt_adm_`), as ADR 0015 named it. An admin token reads as `api` does, asks for
  scans as `operator` does, and makes and revokes server waivers. `vmsctl server token create --scope admin` makes one.
  Tokens, hosts and pruning stay command-line actions on the server's machine. An existing `operator` token does not gain
  this power: asking a host to scan and hiding a finding are different powers.
- In the dashboard, writes follow ADR 0014's rule for a browser: a JSON body, an `Origin` that is the server's own site,
  and an admin session. The form shows which token is acting, so a token shared through a proxy is visible as such.
- On the server's machine: `vmsctl server waiver add|list|revoke --db`, like `server token`, recorded as the command line.
- A waiver is never edited. A change (a later day, another reason) makes a new waiver that **replaces** the old one: the
  old one is revoked in the same transaction, and the two are linked. Revoking needs a reason.
- Every creation and revocation is a row of the hash-chained audit table (ADR 0010). The row records the credential's ID
  and name, and the digest of the waiver's canonical content in its `digest` column (`detail` is cut at 512 bytes). Nobody
  can edit the history of a waiver without breaking the chain.
- Behind an authenticating proxy (ADR 0015), the credential is the proxy's token. There is no user header in 1.1: trusting
  one is a sign-in feature and a new trust boundary. The documentation says to give each admin a token of their own, and
  that a proxy holding an admin token makes everyone it lets in an admin.
- Deleting a host revokes its waivers (audited, reason "host deleted") and detaches them from the deleted row. Host IDs are
  `INTEGER PRIMARY KEY` without `AUTOINCREMENT`, so SQLite can give a deleted ID to the next host. A waiver must never pass
  to it: a waiver applies only while its asset still has the name and host ID it recorded.

### 4. The host's own waivers, and signatures

- A control the host waived arrives as `WAIVED` and stays as it came, with its reason. A server waiver adds nothing to it.
  When the host's waiver lapses (or is removed) and a server waiver covers the control, the server's applies from that
  scan. Each `WAIVED` always shows its source, so nothing takes over silently.
- Server waivers never reach a host. The agent's only job stays "scan now, with a profile you allow" (ADR 0014).
- The `vmsctl.yaml` panel (#434) stays as the export of a server waiver to the host's file. Use it when the host's own
  views should agree: the scan table, CI and `vmsctl report` of files.
- `vmsctl server verify` keeps everything it checks today, with the host's statuses still compared against the documents
  (the new columns too). It also checks that:
  - every waiver matches the audit rows that created and revoked it;
  - every audited waiver still exists;
  - every waiver that is in force names an asset with the recorded name and host ID.

  Making the dashboard show `WAIVED` by editing the database therefore needs a forged audit chain, just as showing `PASS`
  does today. As today, that is caught by whoever kept the latest hash elsewhere; restoring an old backup brings back the
  waivers of that day in the same way.

### 5. What each place shows

- **Read API.** Statuses and counts are the server's verdict, as the compatibility page announced. A control a server
  waiver covers carries two new fields: `hostStatus` (what the host reported) and `waiver`, with `source: "server"`, the
  ID, reason, expiry and who made it. A control the host waived carries `waiver` with `source: "host"`. New paths:
  - `GET /api/v1/waivers`, for any read token: who accepted what is visible to everyone who reads the fleet;
  - `POST /api/v1/waivers` and `POST /api/v1/waivers/{id}/revoke`, for an admin, one waiver or a batch.

  `GET /api/v1/scans/{id}` stays the host's document, unchanged. `GET /api/v1/diff` stays the comparison of two documents,
  as `vmsctl diff` is: a waiver is not a change on the host.
- **Dashboard.** A **Waivers** page lists the waivers in force, those ending within 14 days, and those that ended or were
  revoked, each with its asset and batch. On a host's page and a control's page, an admin gets *Waive on the server* next
  to the existing *Write a waiver*. Everyone sees the source of each `WAIVED`: on the host (`vmsctl.yaml`), or on the server
  (who, why, until when). Scores keep `WAIVED` out of the ratio and beside it (ADR 0010), so a waiver raises a pass rate
  visibly, never silently.
- **Webhook.** Regressions follow the server's verdict, each scan judged at its receive time. A control covered when the
  new scan arrived is not a regression, as with a host's own waiver. A new `waiver` event has an `action` (`created`,
  `revoked` or `expired`), the waiver's fields and a stable ID per waiver and action. An expiry lists the assets that read
  `FAIL` or `MANUAL` again. Hiding a finding is news to the people who watch the fleet.
- **CSV.** The host list keeps its columns, with counts that follow the server's verdict, and adds `waived_on_server` at the
  end. The matrix shows `WAIVED`, and the remediation sheet leaves waived controls out, as the page does. The scan CSV
  (`/scans/{id}?format=csv`) stays a rendering of the host's document, like the diff; the dashboard labels it "as the host
  reported".
- **`vmsctl report --server`.** It reads the documents and checks them locally, as now. Then it applies the server
  waivers the server says are in force on each scan, but only where the document says `FAIL` or `MANUAL`, so that the
  report agrees with the dashboard. One read answer gives those waivers and the scans, at one time. The report marks each
  such control "waived on the server", with ID, reason, expiry and creator, so a server decision never reads as part of a
  signed host result. `--no-server-waivers` leaves them out, for the hosts' own view, as `--no-config` does for a scan.
  Matching is done once, on the server; the command only applies what it is told, and never to a status other than
  `FAIL` or `MANUAL`.

### 6. Expired waivers

A waiver ends after its last day (UTC, by the server's clock): from then on, the current views show the host's status
again. The trend cache can show it up to 30 seconds late. The notifier sends the `waiver` event with `expired` once. The
waiver stays listed under "ended", with its history; nothing is deleted. Earlier scans and past trend points keep the
verdict they had. Renewing means a new waiver that replaces it. A waiver whose revision no longer matches the asset's
latest result is listed as "stale" so it can be renewed or revoked. It is not deleted either.

### 7. Steps (one PR each; each leaves `main` releasable)

1. **Facts from the documents.** Per scan profile revisions and pack digests, and the `ERROR`-check mark, backfilled from
   the stored documents, with `server verify` comparing them too. No visible change.
2. **Waivers, from the command line.** The `waivers` table, `vmsctl server waiver add|list|revoke`, audit rows with the
   content digest, `verify` of waivers, host deletion, and the server's verdict in every read answer (`hostStatus`,
   `waiver`, `GET /api/v1/waivers`, the three times T), in regressions, the trend and the `waiver` event. Docs:
   `docs/fleet.md` and `docs/fleet.ko.md`. Before merging, the read API's load test with a few thousand waivers.
3. **The admin scope and the write API.** The `admin` scope and prefix (the credentials table rebuilt, as in migration
   0006), `POST /api/v1/waivers` (one or a batch), revoke and replace.
4. **Dashboard.** The Waivers page, *Waive on the server* for an admin, the source of each `WAIVED`, and the export of a
   server waiver to `vmsctl.yaml`. Screenshots regenerated.
5. **Exports.** The CSV changes, and `vmsctl report --server` with `--no-server-waivers`.

## Alternatives considered

The design was argued against by a separate reviewer given only the problem and the options. What came of it:

- **Apply waivers at ingest only.** Simplest, with history fixed by construction. But a waiver made today shows only when
  each covered host scans again, and a revoked or expired waiver keeps hiding findings on a host that stopped reporting,
  or on an image nobody scans again. Not chosen.
- **Record the verdict in the derived rows** (at ingest, and again on the latest scans when waivers change or expire). This
  was this ADR's first draft. The reviewer argued against it, and the argument was accepted:
  - it keeps two sources of truth that `verify` has to reconcile;
  - expiry needs a timer, and catching up after downtime;
  - an old scan's verdict would depend on whether it happened to be the latest when a waiver changed.

  The verdict as of a time T gives the same fixed history, takes effect at once, and stores nothing new in the derived
  rows.
- **Overwrite `scan_controls.status` with `WAIVED`.** No query changes. But `server verify` could no longer tell a waived
  control from an edited one, and an expired waiver would need its status restored from the document. Not chosen.
- **Scope by label, or all hosts or images.** The first draft had both. The reviewer argued against them, and the
  argument was accepted:
  - a label is what the host asserts, so a host (or a stolen or label-bound ingest token) could claim a label and turn
    its own exception into one the team appears to have approved;
  - "all" covers hosts added later that nobody has looked at.

  One waiver per asset, made in batches, does the same work with nothing implicit. A label scope may come back later, for
  labels the server assigns itself.
- **Give waivers to the `operator` scope.** No new scope, but every existing operator token would silently gain the power
  to hide findings, and ADR 0015 put waivers with `admin`. Not chosen.
- **Check waivers and `errors: true` on the server.** Not chosen: they need the server to aggregate controls from checks,
  and it keeps only the checks that did not pass. They stay in `vmsctl.yaml`.
- **Send server waivers to the hosts**, so the host's own result says `WAIVED`. One verdict everywhere, but the server
  could then change what every host reports, which principle 3 and ADR 0014 exclude.
- **Regressions on the host's statuses**, with a `waived` mark (the reviewer's first suggestion). Not chosen:
  - a host's own waiver already stops a regression;
  - the dashboard's recent regressions must agree with the webhook;
  - keeping a waiver in force is accepting the finding.

  The reviewer then conceded, on the condition that both scans are judged at their own receive time. That condition is
  taken: if the earlier scan were judged by the waivers in force now, a waiver that expires would make it read `FAIL`,
  and the next real failure would never be reported.
- **`report --server` matching waivers itself** against `GET /api/v1/waivers` (the reviewer's first suggestion). Not
  chosen: it is a second copy of the matching rule. The server says what it applied, and the report applies only that.
  The reviewer conceded, asking for one snapshot (taken), the label "waived on the server" (taken), and a flag to leave
  them out (taken: `--no-server-waivers`).
- **The scan CSV with server waivers applied** (the first draft). Not chosen: it renders the host's document, as the diff
  does. The reviewer's view was taken.
- **A user name from the proxy, or a free-text "approved by".** Not in 1.1:
  - a header is a sign-in feature and a new trust boundary;
  - an unverified name in an audit trail reads as verified.

  The reviewer conceded, asking that the audit record the token's ID and name and that the form show the acting token.
  Both are taken.
- **Binding an image waiver to one image digest.** Not chosen: images are rebuilt on every CI run, so the waiver would
  lapse at each build. Accepted instead: an image waiver survives a base-image change in the same repository, and the
  revision binding and the year limit on expiry are its brakes.
- **A batch that can partly succeed, reporting which assets got a waiver** (the reviewer's suggestion). Not chosen: one
  transaction makes the batch all or nothing, which is simpler to read and to revoke.
- **Waivers with no expiry, or no limit on it.** Without a required expiry, a waiver nobody looks at again is a permanent
  exception. Not chosen: the 366-day limit makes every waiver come back for review at least once a year, as an annual
  audit does.

## Consequences

- The `admin` scope and the `hlt_adm_` prefix are new names of the server API. They are kept for 1.x, as the others are.
- A client that reads statuses from the read API sees `WAIVED` where a host said `FAIL` once someone waives it. The
  compatibility page already says so, and `hostStatus` gives the host's status.
- The read queries go through one place that computes the verdict, which costs a join on every page. The load test decides
  the indexes before step 2 merges.
- Waivers live in the same database and audit chain, so `server backup` and `server verify` cover them.
- This builds what ADR 0010 left out of phase 1 ("editing waivers in the UI") and the `admin` role of ADR 0015. Neither ADR
  is changed.

## Amendments

**2026-12-23, one webhook event for what one action did (#515).** §5 gave the `waiver` event a stable ID per waiver and action: a
batch of 500 hosts would have been 500 messages in a chat channel, and 500 more on the day it ends. Before 1.2 is released, the event
is of an action instead: the waivers made as one batch, those revoked in one transaction, and those of a batch that end on the same
day are one event each. It says once what they have in common, lists at most 100 of them with what differs, and counts all of them. Its ID is
stable and names the action, its time and the first waiver, and each entry has its waiver's ID, so a receiver can still tell repeats per waiver and
action. Not chosen: one event per waiver with one summarised `text`, since a chat service shows the `text` of every event.
