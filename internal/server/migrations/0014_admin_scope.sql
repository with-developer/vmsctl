-- A fourth scope, admin (what an operator may, and the server's waivers: ADR 0023 §3). A CHECK cannot be altered, so credentials is
-- rebuilt, keeping every row and ID: the audit table, the waivers and the agent jobs name a token by its ID, and a revoked or
-- expired token stays one. The migration runs with foreign keys off (see 0010), so the dashboard sessions, which refer to
-- credentials by name, stay as they are. credentials has no index, trigger or view of its own to restore.
CREATE TABLE credentials_new (
  id           INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('token')),
  scope        TEXT NOT NULL CHECK (scope IN ('ingest', 'api', 'operator', 'admin')),
  name         TEXT NOT NULL,
  prefix       TEXT NOT NULL,
  hash         TEXT NOT NULL UNIQUE,
  bound_name   TEXT,
  bound_host_id TEXT,
  created_at   TEXT NOT NULL,
  last_used_at TEXT,
  expires_at   TEXT,
  revoked_at   TEXT,
  pubkey       TEXT NOT NULL DEFAULT ''
);
;;
INSERT INTO credentials_new (id, kind, scope, name, prefix, hash, bound_name, bound_host_id, created_at, last_used_at, expires_at, revoked_at, pubkey)
  SELECT id, kind, scope, name, prefix, hash, bound_name, bound_host_id, created_at, last_used_at, expires_at, revoked_at, pubkey FROM credentials;
;;
DROP TABLE credentials;
;;
ALTER TABLE credentials_new RENAME TO credentials;
