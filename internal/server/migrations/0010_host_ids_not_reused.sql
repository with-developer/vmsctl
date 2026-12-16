-- A host's ID is never given to another host (#472): without AUTOINCREMENT, SQLite gives the ID of the deleted host
-- with the highest ID to the next one, and what points at a host by its ID (a server waiver, ADR 0023) would then point
-- at another machine. SQLite cannot add AUTOINCREMENT to a table, so hosts is rebuilt as
-- https://www.sqlite.org/lang_altertable.html#otheralter says: the migration runs with foreign keys off (dropping hosts
-- would otherwise delete every scan), and the foreign keys are checked before it commits. hosts has no index, trigger or
-- view of its own to restore: its UNIQUE constraint is part of the table.
CREATE TABLE hosts_new (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  name           TEXT NOT NULL,
  host_id        TEXT NOT NULL DEFAULT '',
  created_at     TEXT NOT NULL,
  last_scan_at   TEXT,
  pubkey         TEXT NOT NULL DEFAULT '',
  agent_seen_at  TEXT,
  agent_profiles TEXT NOT NULL DEFAULT '',
  os             TEXT NOT NULL DEFAULT '',
  labels         TEXT NOT NULL DEFAULT '',
  kind           TEXT NOT NULL DEFAULT 'host',
  UNIQUE (name, host_id)
);
;;
INSERT INTO hosts_new (id, name, host_id, created_at, last_scan_at, pubkey, agent_seen_at, agent_profiles, os, labels, kind)
  SELECT id, name, host_id, created_at, last_scan_at, pubkey, agent_seen_at, agent_profiles, os, labels, kind FROM hosts;
;;
DROP TABLE hosts;
;;
ALTER TABLE hosts_new RENAME TO hosts;
;;
-- The copy set the sequence to the highest remaining ID. A host deleted before this migration may have had a higher one:
-- every deletion is audited as "host <ID> <name> with <n> scans", so the sequence starts above those too.
INSERT INTO sqlite_sequence (name, seq) SELECT 'hosts', 0 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'hosts');
;;
UPDATE sqlite_sequence SET seq = max(seq,
    coalesce((SELECT max(id) FROM hosts), 0),
    coalesce((SELECT max(CAST(substr(detail, 6) AS INTEGER)) FROM audit WHERE action = 'host-deleted' AND detail LIKE 'host %'), 0))
  WHERE name = 'hosts';
