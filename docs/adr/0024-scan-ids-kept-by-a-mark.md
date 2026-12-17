# 0024. Scan IDs are never given again: a mark and a trigger, not a rebuild of scans

- Status: Accepted
- Date: 2026-12-16

## Context

The fleet server numbers hosts and scans with SQLite's `INTEGER PRIMARY KEY`. Without `AUTOINCREMENT`, SQLite gives a new
row the highest remaining ID plus one. So deleting the row with the highest ID frees that ID for the next row. For hosts
this let a deleted host's number, and what pointed at it, go to another machine (#472). For scans, deleting the host
that has the newest scans lets their IDs go to the next scans that arrive. An old `/api/v1/scans/<id>` link, or a
dashboard link to a scan, then opens another host's scan (#475). Retention never frees the highest scan ID, because it
always keeps every host's latest scan. Only `vmsctl server host delete` does, and only a few IDs at a time.

SQLite cannot add `AUTOINCREMENT` to a table. The table has to be rebuilt: create a new one, copy every row, drop the old
one, rename. Migration 0010 does that for `hosts` (#474), a small table: 219 ms at 2,000 hosts × 7 scans and 936 ms at
2,000 hosts × 30 scans, almost all of it the foreign-key checks. `scans` is the largest table: every stored document, as
gzipped JSON, is a column of it. A rebuild of `scans` was built and measured on a laptop at 2,000 hosts × 30 scans
(59,970 scans, a 1.25 GiB file):

- It took 5.8 s, at the first start after the upgrade.
- At its peak it needed free disk of about 1.15 times the file: 720 MiB of write-ahead log plus 713 MiB of new pages.
- It left the file 1.57 times as large: the old table's pages are freed but not returned, and later results reuse them.

The cost grows with the stored results. At the default retention (400 days of daily scans, 800,000 results), linear
extrapolation gives about 80 s and about 19 GiB of free disk, once, at startup, in a minor release. If the disk is too
small, the migration rolls back and the server does not start. All this to stop a few IDs being given again after a
host is deleted.

## Decision

`scans` keeps its table. Migration 0011 adds:

- **`scan_id_mark`**, one row (`one = 1`) holding `last`, the highest scan ID ever given.
- **An `AFTER INSERT` trigger on `scans`.** It refuses a scan whose ID is not above `last` (`RAISE(ABORT)`), and
  otherwise raises `last` to the new ID. After the insert, `NEW.id` is the ID the row got, even when the insert named
  none. Before the insert that value is undefined, so the trigger runs after it.

Ingest gives a new scan the ID `(SELECT last + 1 FROM scan_id_mark)`. A retry of a stored result (`ON CONFLICT DO
NOTHING`) inserts no row, so it uses up no ID. An insert from anywhere else that names no ID gets the highest remaining ID
plus one. It is refused when a deletion made that an ID given before, and accepted (raising the mark) otherwise.

The mark starts at the largest of:

- the highest remaining scan ID;
- the highest `agent_jobs.scan_row`;
- the highest scan ID in the notifier's state (`scan-cursor`, `silent-*`), counting only numbers of at most 15 digits,
  so a damaged value cannot use up the IDs;
- the number of `ingest` audit rows. Every stored scan was audited as an ingest in the transaction that stored it, and
  the old schema gave a new scan the highest ID plus one, so no scan ever had an ID above that number. This covers the
  IDs held outside the database: links, webhook receivers.

`hosts` keeps the rebuild of 0010. The table is small, and `AUTOINCREMENT` there needs no code of ours.

## Consequences

- The migration is two `CREATE` statements and one `INSERT`. It copies nothing and needs no free disk. Measured at
  2,000 hosts × 30 scans (`TestLoadScanIDMark`), it takes 0.95 s. Almost all of that is the migration runner's two
  foreign-key checks (0.47 s each), which every migration pays. It no longer grows with the stored documents.
- Ingest gains one subquery and one trigger per new scan. `IngestScan` took 871 µs and 881 µs per scan before, and
  901 µs after, in two runs: about 3% more.
- Scan IDs come from our code and the trigger, not from SQLite. Whatever inserts into `scans` must take its ID from the
  mark; the trigger refuses one that would reuse an ID, so a mistake fails loudly rather than reusing silently.
- A server of an earlier release on a database migrated to 0011 inserts scans without an ID. That works until the
  host with the newest scans is deleted; after that, the trigger refuses every result it receives, with "scan ID
  already given". From 1.0 on, a server of an earlier release refuses to start on such a database, so this happens
  only to one that keeps running while a newer binary's command migrates it, or to a release before 1.0. Going back to
  an older release is not supported ([compatibility](../compatibility.md)), and `docs/fleet.md` says to upgrade the
  server before using a newer binary's commands that change its database. Refusing is
  deliberate: the alternative is giving an ID again, which is what this decision exists to prevent.
- `VACUUM INTO` backups keep the table and the trigger, so a restored backup keeps the mark too.
- **To undo:** a later migration drops the trigger and `scan_id_mark`, and ingest goes back to the insert without an ID.
  Scan IDs can then be reused again after a host is deleted. To get `AUTOINCREMENT` instead, a later migration rebuilds
  `scans` as 0010 rebuilds `hosts`, sets `sqlite_sequence` for `scans` to `last`, and then drops the mark and the
  trigger. It pays the rebuild costs above once.
