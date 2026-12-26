# 0028. The latest result is of a host and a profile

- Status: Accepted (amends [0010](0010-fleet-server-and-dashboard.md))
- Date: 2026-12-26

## Context

The server took the latest scan of each host as what is known of it. That was the same thing while a host had one profile. A host can
have several: scanned by separate cron lines, by an agent asked for one of them, or by a policy pack beside the built-in ones. The latest
scan then says nothing of the profiles it was not made with, and the server read that as "this host does not use them" (#751):

- when every host was scanned with `kisa-2026` after `essentials`, `essentials` was gone from the list of profiles and all pages, and the
  waivers of its controls were listed as stale;
- the webhook compared a result with the scan before it, whatever that was of: a control that got worse behind a scan with
  another profile was never reported;
- the overview compared the same two scans and took "the scan before does not have this control" for "it was not failing": controls that
  failed all along were shown as just got worse.

## Decision

**The latest result, and the one before it, are those of a host and a profile.** Every page, sheet, waiver, webhook event, trend and
report uses that, so that one scan with two profiles and a scan with each say the same. Only "when was this host last heard of" is still
about the host: the `stale` webhook event (a host that scans with any profile is not silent), the last scan in `hosts`, and the views
of every profile together (`?profile=all`).

- A control that the previous result of its profile did not have is neither worse nor fixed, everywhere. The overview did not do that yet.
- `latestScan`, `lastScanAt` and `stale` of a host are those of its result of the profile that is asked for. `results` is new
  and has them for each profile. No field changed its type or is gone. A request for the host list that names no profile still gets those of
  the latest scan: `vmsctl report --server` up to 1.6 sends that, and fetches that scan. Its counts are of that scan too, none when it has
  no result of the default profile, so that no entry has the date or the image tag of one scan and the numbers of another.
- **A profile that a host is not scanned with any more keeps its last result there.** The server cannot tell a profile that was given up
  from a schedule that broke, and a finding that disappears by itself is the worse mistake. The result goes stale as that of a silent
  host does (7 days), with its date. A result that much older than the host's latest scan does not make its host a user of the profile
  when the server picks the default one, so that a fleet that moves on to another profile sees that one first.
- Retention keeps the latest scan of every host with each profile.

### The table `profile_scans`

Which scans of a host have a profile was only in `scan_controls`, behind the scans. Measured on 500 hosts with 100 scans each, some with one
profile and some with two (50,000 scans, 1 GB):

| | From `scan_controls` | From `profile_scans` |
|---|---|---|
| The latest result of every host and profile, which every page needs | 218 ms, more with every scan | 2.3 ms |
| Storing a result | 0.96 ms | 0.97 ms |

No index helps: the host and the time are in one table, the profile in the other. So migration 0015 adds `profile_scans` (host, profile, receive
time, scan), about 5 MB there, filled from the stored results in 5 seconds when the server starts. A trigger on `scan_controls` fills it
from then on, so that a server of an earlier release that still runs on the database does too. It is a copy, so `server verify` compares it with the
documents. As with every migration, going back takes the backup made before it.

With it, the pages take what they took before (overview 91 ms and 99 before, host list 72 and 71, trend of 30 days 33 and 30, matrix 62 and 55).

## Alternatives considered

- **Joining the results of a host's profiles into one "current" document at ingest.** The rest of the server would not change, but the
  evidence, the digest and the signature of what the server shows would be of no document that a host sent.
- **The columns `host_row` and `received_at` in `scan_controls`**, with an index over them. No second table, but it is the largest one: millions of rows
  would be rewritten at the upgrade, dozens for every scan with a profile.
- **Dropping a profile's result when it is some days old, or when the host sent several scans without it.** A policy that has to guess, for a
  profile scanned once a month and for a cron line that broke, and what it gets wrong is a failure that is not shown. Not chosen.
- **A button to drop one profile of a host.** Possible later on top of this; deleting the host does it today. (Added since as a command, not as a button: see the amendments.)
- **A webhook event for a profile that went stale on a host that still reports.** It would fire for every host when a fleet changes its
  profile. The dashboard shows it. Not now.

## Amendments

**2026-12-26, a signed result is newer than the latest one of its profiles (#764).** ADR 0010 refused a signed result that did not start after
every scan of the host, so that a captured one cannot come back once the original was pruned. A host that scanned with two profiles at the same time
lost one of the two results. What has to hold is that a result never becomes the latest *of its profile* again, so it is compared there:

- It has to have started after every stored scan of the host that has **any** of its profiles. A result with two profiles that is newer in one and
  older in the other is refused: it is one document, and cannot be taken in part.
- A scan without a control is of no profile. Such a result is compared with every scan, and every result with such a scan.
- It may have started at most **one hour** before the host's latest scan, whatever that was made with. Scans that run at the same time end in any order,
  but take minutes. Without the limit, a result that was signed and never sent could come up to 400 days later as the first one of its profile.

Retention keeps the latest scan of the host and of each profile, so whatever was pruned has a newer one left in each of its profiles. (A release before
1.7.0 kept only that of the host. What it pruned can come back only from less than an hour before the host's latest scan, that is, for a host that has been silent
for as long as the retention.)
The profiles are in the signed document: whoever captured it cannot change them. A test has a host send results in any order while others are pruned and
sent again, and checks that none is accepted twice. Not chosen: a mark of the highest start time per host and profile, which would say the same as the scans that
are kept, and would have to be verified too; and an order within the second (the scan ID), which the host asserts.

**2026-12-26, the results of one profile of a host can be deleted (#762).** A profile that was given up kept its last result until the whole
host was deleted, with the results of every other profile, the registered key and the waivers. The server still does not guess what was given up: a person says so.

- **Only a profile that the host's latest scan does not have.** While it is scanned with, the next result would bring it back, and the person who
  deleted it would think that the findings are gone. A profile with a schedule of its own can still be deleted between two scans, since the server does not know
  schedules. So the latest scan of a host is never deleted, and a host never loses its last result this way.
- **A scan with this profile only is deleted. One with other profiles too keeps its document**, byte for byte: it may be signed, and its digest is in the
  audit chain. What the server derived from it for the profile (`scan_controls`, `scan_profiles`, `profile_scans`) is deleted, so nothing counts it. The
  document, its CSV and the comparison of two scans still have it, as they show what the host sent and not what the server makes of it. The rows of
  the checks stay, since a check is not of a profile.
- **The audit row is the record of the deletion**, in the hash chain: the host by its number and its name, the profile, and the start of the latest scan
  that was deleted or taken out. Ingest reads it for every result, signed or not, and refuses one of that host and profile that did not start after it.
  Without that a deleted result could be sent again and be the latest one, as nothing newer of the profile is left to compare it with.
  `server verify` reads it too: a kept document has more controls than its rows exactly for the profiles whose deletion is after its ingest in the chain,
  and the latest scan of a host never does. The row has to have the name of the host as well as its number: whoever edits the database could give the number to another
  host, while the name is in the documents, whose digests the chain has. The name ends the row, since the host chooses it.
  A table of its own would have been a second statement of the same that has to be verified against the first. Migration 0016 adds an index for these rows (looking up a host is
  one search in it), and makes an earlier release refuse the database: it would accept the deleted results again, and `verify` of it would report the kept ones.
- **The waivers of the profile on the host are revoked**, as they are with a host. They would cover the finding again without anyone looking when the profile comes back.
- **Only on the command line of the server's machine**, `vmsctl server host delete ID --profile P --yes`, as a whole host is deleted (ADR 0015, 0023). No token may, an
  `admin` token neither, and the dashboard has no button. An admin can already hide a finding with a waiver, but a waiver is shown, ends on a day, can be revoked, and
  leaves the result as it was. A deletion destroys the original, signed or not, and cannot be undone. The `admin` tokens that were handed out
  would have got that power silently with an upgrade. A call of the API and a button can be added later without breaking anything; a power that was given is hard to take back.

Not chosen: refusing while a scan with other profiles is stored (a host that was scanned with two profiles at once until yesterday could not be tidied up until those were
pruned), deleting those scans whole (it takes history of a profile that nobody asked to delete), and hiding the profile with a mark that every query has to
know (each new query would be a chance to forget it).
