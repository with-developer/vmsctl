-- What a waiver kept by the server has to match besides a control's status (ADR 0023 §2), read from each stored document:
-- the revision and the digest of every profile that has a control in the result, and whether a check of a control is ERROR.
-- (The policy packs a scan names are in scans.packs since 0008.) A profile whose revision the document does not say has no
-- row, and a digest it does not say is NULL: not known, so a comparison with a waiver's revision or digest never holds.
CREATE TABLE scan_profiles (
  scan_row INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  profile  TEXT NOT NULL,
  revision INTEGER NOT NULL,
  digest   TEXT,
  PRIMARY KEY (scan_row, profile)
) WITHOUT ROWID;
;;
-- 1: a check of the control is ERROR; 0: none is, once the scan is not in scan_facts_todo; NULL: the document does not say.
-- A constant default changes no row, so the table with the most rows is not rewritten: only the few that are not 0 are
-- updated.
ALTER TABLE scan_controls ADD COLUMN error_check INTEGER DEFAULT 0;
;;
-- The scans whose facts were not read from their documents yet. SQL cannot read the gzipped documents, so fillScanFacts
-- (facts.go) does whenever a database with such scans is opened to change it: after this migration all of them, in batches
-- that are each committed. An upgrade that is stopped goes on from here at the next start.
CREATE TABLE scan_facts_todo (
  scan_row INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE
);
;;
INSERT INTO scan_facts_todo (scan_row) SELECT id FROM scans;
;;
-- Ingest writes the facts of a new scan and takes it off the list in the same transaction. A server of an earlier release
-- that is still running on this database knows nothing of either: its scans stay on the list until the next start.
CREATE TRIGGER scan_facts_todo_add AFTER INSERT ON scans
BEGIN
  INSERT INTO scan_facts_todo (scan_row) VALUES (NEW.id);
END;
