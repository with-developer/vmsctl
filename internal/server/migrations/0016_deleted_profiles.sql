-- The results of a profile that a host is not scanned with any more can be deleted (#762, ADR 0028). The audit row of a deletion says until
-- when results are gone: ingest looks there for every result it receives, so that none of them comes back, and "vmsctl server verify" reads there
-- which controls of a stored document have no rows. That is in no other table, which could say something else than the audit chain. A server of an
-- earlier release knows neither, and refuses the database because of this migration.
CREATE INDEX audit_profile_deleted ON audit (detail) WHERE action = 'profile-deleted';
