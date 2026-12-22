-- Waivers kept by the server (ADR 0023): the decision to accept a finding on one host or image, for a reason, until a day.
-- Nothing derived is stored: whether a waiver covers a control of a scan is decided when it is read (waivers.go).
-- A waiver is never edited. Its creation and its revocation each have an audit row with the digest of what they say, and
-- "vmsctl server verify" compares them. asset is the number of the host's row, not a reference: a host's number is never given
-- to another one (0010), deleting the host revokes its waivers, and they stay listed with the name and host ID it had.
-- STRICT: a value of another type would compare in another way than it reads (a blob is after every text), so a day or a
-- time that is not text is refused.
CREATE TABLE waivers (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  batch           TEXT NOT NULL,
  asset           INTEGER NOT NULL,
  asset_name      TEXT NOT NULL,
  asset_host_id   TEXT NOT NULL,
  asset_kind      TEXT NOT NULL,
  profile         TEXT NOT NULL,
  control_id      TEXT NOT NULL,
  revision        INTEGER NOT NULL,
  digest          TEXT NOT NULL,
  reason          TEXT NOT NULL,
  expires         TEXT NOT NULL,
  created_at      TEXT NOT NULL,
  created_by_kind TEXT NOT NULL,
  created_by_id   INTEGER NOT NULL,
  created_by_name TEXT NOT NULL,
  replaces        INTEGER NOT NULL,
  revoked_at      TEXT,
  revoked_by_kind TEXT,
  revoked_by_id   INTEGER,
  revoked_by_name TEXT,
  revoke_reason   TEXT,
  replaced_by     INTEGER
) STRICT;
;;
CREATE INDEX waivers_by_control ON waivers (asset, profile, control_id);
