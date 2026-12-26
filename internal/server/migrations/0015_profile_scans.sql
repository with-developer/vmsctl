-- Which scans of a host have results of which profile (#751, ADR 0028): the latest result of a host is the latest of each profile,
-- since a host may scan with one profile now and with another one an hour later. The profiles of a scan are those of its rows in
-- scan_controls; finding the latest scan with a profile there means walking the scans of the host back, and finding which profiles a
-- host has means reading every scan it ever sent. host_row and received_at are those of the scan, which never change.
CREATE TABLE profile_scans (
  host_row    INTEGER NOT NULL,
  profile     TEXT NOT NULL,
  received_at TEXT NOT NULL,
  scan_row    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  PRIMARY KEY (host_row, profile, received_at, scan_row)
) WITHOUT ROWID;
;;
INSERT INTO profile_scans (host_row, profile, received_at, scan_row)
  SELECT DISTINCT s.host_row, c.profile, s.received_at, s.id FROM scans s CROSS JOIN scan_controls c ON c.scan_row = s.id;
;;
CREATE UNIQUE INDEX profile_scans_by_scan ON profile_scans (scan_row, profile);
;;
-- Whoever stores the controls of a scan, a server of an earlier release that is still running on this database too, stores this with
-- them.
CREATE TRIGGER profile_scans_add AFTER INSERT ON scan_controls
WHEN NOT EXISTS (SELECT 1 FROM profile_scans WHERE scan_row = NEW.scan_row AND profile = NEW.profile)
BEGIN
  INSERT INTO profile_scans (host_row, profile, received_at, scan_row) SELECT host_row, NEW.profile, received_at, id FROM scans WHERE id = NEW.scan_row;
END;
