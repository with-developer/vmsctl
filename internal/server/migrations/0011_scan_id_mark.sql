-- A scan's ID is never given to another scan (#475, ADR 0024): scans is INTEGER PRIMARY KEY without AUTOINCREMENT, so
-- deleting the host that has the newest scans freed their IDs, SQLite gave them to the next scans, and an old
-- /api/v1/scans/<id> link opened another host's scan. scans is the largest table, and adding AUTOINCREMENT would mean
-- rebuilding it, documents and all, so a mark keeps the highest scan ID ever given instead: ingest gives the next scan
-- the mark plus one, and the trigger below raises the mark and refuses a scan whose ID is not above it.
CREATE TABLE scan_id_mark (
  one  INTEGER PRIMARY KEY CHECK (one = 1),
  last INTEGER NOT NULL
);
;;
-- The mark starts above the highest remaining ID. The scans of a host deleted before this migration may have had higher
-- ones, and no deletion recorded them. What still holds a scan ID is counted (an agent job's answer, the webhook's cursor
-- and the latest scans of the silent hosts it reported), and so is every result received: each stored scan was audited
-- as an ingest in the transaction that stored it, and the old schema gave a new scan the highest ID plus one, so no scan
-- ever had an ID above the number of ingests. A number of more than 15 digits in the notifier's state is damage, not a
-- scan ID, and must not use up the IDs.
INSERT INTO scan_id_mark (one, last) SELECT 1, max(
    coalesce((SELECT max(id) FROM scans), 0),
    coalesce((SELECT max(scan_row) FROM agent_jobs), 0),
    coalesce((SELECT max(CAST(substr(value, instr(value, '|') + 1) AS INTEGER)) FROM notify_state
      WHERE (name = 'scan-cursor' OR name LIKE 'silent-%') AND instr(value, '|') > 0
        AND length(substr(value, instr(value, '|') + 1)) BETWEEN 1 AND 15), 0),
    (SELECT count(*) FROM audit WHERE action = 'ingest'));
;;
-- After the insert, NEW.id is the ID the row got, also when the insert named none (before it, that is undefined). An
-- insert that names no ID gets the highest remaining one plus one, which a deletion can bring down to an ID given before:
-- refused, so every scan's ID is above every ID given before it.
CREATE TRIGGER scan_id_mark_raise AFTER INSERT ON scans
BEGIN
  SELECT RAISE(ABORT, 'scan ID already given: insert scans with the ID after scan_id_mark.last')
    WHERE NEW.id <= (SELECT last FROM scan_id_mark);
  UPDATE scan_id_mark SET last = NEW.id;
END;
