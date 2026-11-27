-- Publication credential holders (SNP-06 / SNP-13 slices S1 and S2,
-- docs/design/publication-credential-holders.md §3.1, §4).
--
-- A holder is an administrator's record that one node holds the bucket
-- credential of one role for one destination identity (the triple F1 of the
-- design: backend_id, backend_config_sha256, backend_scope). The record is the
-- authority; a role the node reports about itself (credential_role below) is
-- a consistency check and never a grant. In these slices nothing reads either
-- to choose a collector: selection, reassignment and the multipart sweep on the
-- control plane are unchanged.
--
-- The administrator commands of internal/machines/publication_credential_holders.go
-- are the only writers, apart from node revocation, which withdraws the node's
-- live rows in its own transaction. Rows are never deleted or truncated. Identity, role
-- and grant columns never change; a withdrawal and a rotation mark are each
-- written once. Role changes are a withdrawal and a new grant.
--
-- rotated_by/rotated_at are for the rotation report of slice S5 (design §3.3).
-- No command writes them yet.
--
-- The assignment disposition source_not_collector is for the initial pick of
-- slice S4 (design §3.2). No code writes it yet. The unnamed column CHECK of
-- 0059 is replaced by a named one.
--
-- There is no backfill: no holder is inferred from past reports (design §4).

CREATE TABLE snapshot_publication_credential_holders (
 id text PRIMARY KEY CONSTRAINT snapshot_publication_credential_holders_id CHECK (id ~ '^[0-9a-f]{32}$'),
 node_id text NOT NULL CONSTRAINT snapshot_publication_credential_holders_node REFERENCES nodes(id),
 backend_id text NOT NULL CONSTRAINT snapshot_publication_credential_holders_backend_id CHECK (backend_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 backend_config_sha256 text NOT NULL CONSTRAINT snapshot_publication_credential_holders_config CHECK (backend_config_sha256 ~ '^[0-9a-f]{64}$'),
 backend_scope text NOT NULL CONSTRAINT snapshot_publication_credential_holders_scope CHECK (backend_scope IN ('local','independent_unqualified')),
 role text NOT NULL CONSTRAINT snapshot_publication_credential_holders_role CHECK (role IN ('publisher','collector')),
 granted_by text NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 128),
 granted_at timestamptz NOT NULL,
 revoked_by text CHECK (revoked_by IS NULL OR length(revoked_by) BETWEEN 1 AND 128),
 revoked_at timestamptz,
 rotated_by text CHECK (rotated_by IS NULL OR length(rotated_by) BETWEEN 1 AND 128),
 rotated_at timestamptz,
 CONSTRAINT snapshot_publication_credential_holders_revocation CHECK ((revoked_by IS NULL)=(revoked_at IS NULL) AND (revoked_at IS NULL OR revoked_at>=granted_at)),
 CONSTRAINT snapshot_publication_credential_holders_rotation CHECK ((rotated_by IS NULL)=(rotated_at IS NULL) AND (rotated_at IS NULL OR rotated_at>=granted_at))
);
-- One live row per node and destination identity, whatever its role.
CREATE UNIQUE INDEX snapshot_publication_credential_holders_live ON snapshot_publication_credential_holders (node_id,backend_id,backend_config_sha256,backend_scope) WHERE revoked_at IS NULL;
CREATE INDEX snapshot_publication_credential_holders_identity ON snapshot_publication_credential_holders (backend_id,backend_config_sha256,backend_scope,role) WHERE revoked_at IS NULL;

CREATE FUNCTION guard_snapshot_publication_credential_holders() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP IN ('DELETE','TRUNCATE') THEN
  RAISE EXCEPTION 'publication credential holders are never deleted' USING ERRCODE='23514',CONSTRAINT='snapshot_publication_credential_holders_kept';
 END IF;
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.node_id IS DISTINCT FROM OLD.node_id OR NEW.backend_id IS DISTINCT FROM OLD.backend_id
  OR NEW.backend_config_sha256 IS DISTINCT FROM OLD.backend_config_sha256 OR NEW.backend_scope IS DISTINCT FROM OLD.backend_scope
  OR NEW.role IS DISTINCT FROM OLD.role OR NEW.granted_by IS DISTINCT FROM OLD.granted_by OR NEW.granted_at IS DISTINCT FROM OLD.granted_at
  OR (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by))
  OR (OLD.rotated_at IS NOT NULL AND (NEW.rotated_at IS DISTINCT FROM OLD.rotated_at OR NEW.rotated_by IS DISTINCT FROM OLD.rotated_by)) THEN
  RAISE EXCEPTION 'publication credential holder grant is immutable' USING ERRCODE='23514',CONSTRAINT='snapshot_publication_credential_holders_immutable';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER snapshot_publication_credential_holders_guard BEFORE UPDATE OR DELETE ON snapshot_publication_credential_holders FOR EACH ROW EXECUTE FUNCTION guard_snapshot_publication_credential_holders();
CREATE TRIGGER snapshot_publication_credential_holders_truncate BEFORE TRUNCATE ON snapshot_publication_credential_holders FOR EACH STATEMENT EXECUTE FUNCTION guard_snapshot_publication_credential_holders();

-- The role a collector's own backend file names (slice S2). NULL is a node
-- that names none, including every REV_S3 node.
ALTER TABLE snapshot_publication_collector_reports ADD COLUMN credential_role text CONSTRAINT snapshot_publication_collector_reports_credential_role CHECK (credential_role IN ('publisher','collector'));

ALTER TABLE snapshot_publication_collection_assignments DROP CONSTRAINT snapshot_publication_collection_assignments_disposition_check;
ALTER TABLE snapshot_publication_collection_assignments ADD CONSTRAINT snapshot_publication_collection_assignments_disposition CHECK (disposition IN ('source_revoked','source_declared_lost','source_not_collector'));
