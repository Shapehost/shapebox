-- Checkpoint holds left on a node by its revoke (register CKP-104, option B,
-- owner decision 2026-12-05; docs/design/checkpoint-revoked-node-release.md §6).
--
-- Every checkpoint hold (checkpoint reservation, cold recovery source disk,
-- retry resume copy) is released only by a receipt its node delivers, and a
-- revoked node delivers none. node-revoke therefore refuses while the node
-- still holds any, unless the administrator accepts the leak explicitly, or
-- the revoke reason is compromised (never delayed). Such a revoke writes one
-- row here, in the revoke's transaction: who accepted it, when, on which
-- basis, and the holds by kind as counted under the node row lock. The holds
-- themselves stay charged; this row releases nothing.
--
-- A row is written once per node, only for its first revoke, and only while
-- the node is revoked in the same transaction. Rows refuse UPDATE, DELETE and
-- TRUNCATE. The triggers bind the control plane's queries only: the role that
-- owns the table, and a database superuser, can drop them.
--
-- No existing table, column, constraint, index or trigger changes, and no row
-- is written.
CREATE TABLE node_revoke_checkpoint_holds (
 node_id text PRIMARY KEY REFERENCES nodes(id),
 basis text NOT NULL CHECK (basis IN ('accepted','compromised')),
 actor_id text NOT NULL CHECK (octet_length(actor_id) BETWEEN 1 AND 128),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 checkpoint_holds bigint NOT NULL CHECK (checkpoint_holds >= 0),
 checkpoint_disk_mib bigint NOT NULL CHECK (checkpoint_disk_mib >= 0),
 cold_source_holds bigint NOT NULL CHECK (cold_source_holds >= 0),
 cold_source_disk_mib bigint NOT NULL CHECK (cold_source_disk_mib >= 0),
 resume_copy_holds bigint NOT NULL CHECK (resume_copy_holds >= 0),
 resume_copy_disk_mib bigint NOT NULL CHECK (resume_copy_disk_mib >= 0),
 CONSTRAINT node_revoke_checkpoint_holds_present CHECK (checkpoint_holds + cold_source_holds + resume_copy_holds > 0)
);

CREATE FUNCTION guard_node_revoke_checkpoint_holds() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF EXISTS(SELECT 1 FROM nodes WHERE id=NEW.node_id AND state='Revoked' AND revoked_at IS NOT NULL) THEN
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'checkpoint holds are recorded only with the node revoke' USING ERRCODE='23514',CONSTRAINT='node_revoke_checkpoint_holds_revoked';
 END IF;
 RAISE EXCEPTION 'node revoke checkpoint holds are immutable' USING ERRCODE='23514',CONSTRAINT='node_revoke_checkpoint_holds_immutable';
END $$;
CREATE TRIGGER node_revoke_checkpoint_holds_guard BEFORE INSERT OR UPDATE OR DELETE ON node_revoke_checkpoint_holds FOR EACH ROW EXECUTE FUNCTION guard_node_revoke_checkpoint_holds();
CREATE TRIGGER node_revoke_checkpoint_holds_no_truncate BEFORE TRUNCATE ON node_revoke_checkpoint_holds FOR EACH STATEMENT EXECUTE FUNCTION guard_node_revoke_checkpoint_holds();
