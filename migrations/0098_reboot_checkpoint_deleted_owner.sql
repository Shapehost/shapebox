-- Reboot registration and storage-only collection of a checkpoint-deleted
-- owner (register CKP-102 remainder 2 and the disposed-suspend row CKP-118;
-- design docs/design/reboot-checkpoint-deleted-owner.md §4.3 and §5, slices
-- CD1 and CD2).
--
-- A checkpoint delete (machine.checkpoint.delete) ends with the machine
-- deleted and released and never writes a machine_deletions row. Its
-- authority is the anchor machine_checkpoints row whose cleanup_operation_id
-- is the delete and whose cleanup_receipt is the completed helper receipt.
-- Registration binds the canonical re-encoding of that receipt and command to
-- the host's checkpoint-deletions/{intent,completed}.json, so once the receipt
-- is recorded the anchor, the checkpoints the delete pinned and their released
-- holds are retained history: refuse every UPDATE of the bound columns, every
-- DELETE and every TRUNCATE. No product writer changes them after completion
-- (CompleteCheckpointCleanup writes cleanup_receipt once, while it is NULL;
-- every hold release updates only a row whose released_at is NULL).
-- Every pinned row is retired by the completion, so the pinned check runs
-- only for a retired row, and the hold check only for a released hold. Both
-- lookups name the trigger's own schema (TG_TABLE_SCHEMA) and run only
-- inside those branches, so a write in any other case plans no lookup and
-- never depends on search_path.
CREATE FUNCTION preserve_completed_checkpoint_cleanup() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE pinned boolean;
BEGIN
 IF OLD.cleanup_receipt IS NOT NULL THEN
  IF TG_OP='DELETE' OR NEW.cleanup_operation_id IS DISTINCT FROM OLD.cleanup_operation_id OR NEW.cleanup_command IS DISTINCT FROM OLD.cleanup_command OR NEW.cleanup_receipt IS DISTINCT FROM OLD.cleanup_receipt OR NEW.abort_receipt IS DISTINCT FROM OLD.abort_receipt OR NEW.suspend_receipt IS DISTINCT FROM OLD.suspend_receipt OR NEW.state IS DISTINCT FROM OLD.state OR NEW.machine_id IS DISTINCT FROM OLD.machine_id THEN
   RAISE EXCEPTION 'completed checkpoint delete is immutable' USING ERRCODE='23514',CONSTRAINT='machine_checkpoint_cleanup_history';
  END IF;
 ELSIF OLD.state='retired' THEN
  IF (TG_OP='DELETE' OR NEW.suspend_receipt IS DISTINCT FROM OLD.suspend_receipt OR NEW.state IS DISTINCT FROM OLD.state OR NEW.machine_id IS DISTINCT FROM OLD.machine_id) THEN
   EXECUTE format('SELECT EXISTS(SELECT 1 FROM %1$I.machine_checkpoints c JOIN %1$I.machine_checkpoints a ON a.machine_id=c.machine_id WHERE c.id=$1 AND c.state=''retired'' AND a.cleanup_receipt IS NOT NULL AND a.cleanup_command->''checkpoints'' @> jsonb_build_array(jsonb_build_object(''checkpoint_id'',c.id)))', TG_TABLE_SCHEMA) INTO pinned USING OLD.id;
   IF pinned THEN
    RAISE EXCEPTION 'checkpoint pinned by a completed checkpoint delete is immutable' USING ERRCODE='23514',CONSTRAINT='machine_checkpoint_cleanup_history';
   END IF;
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER machine_checkpoint_cleanup_history BEFORE UPDATE OR DELETE ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION preserve_completed_checkpoint_cleanup();
CREATE FUNCTION preserve_checkpoint_cleanup_release() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE pinned boolean;
BEGIN
 IF OLD.released_at IS NOT NULL THEN
  EXECUTE format('SELECT EXISTS(SELECT 1 FROM %1$I.machine_checkpoints c JOIN %1$I.machine_checkpoints a ON a.machine_id=c.machine_id WHERE c.id=$1 AND c.state=''retired'' AND a.cleanup_receipt IS NOT NULL AND a.cleanup_command->''checkpoints'' @> jsonb_build_array(jsonb_build_object(''checkpoint_id'',c.id)))', TG_TABLE_SCHEMA) INTO pinned USING OLD.checkpoint_id;
  IF pinned THEN
   RAISE EXCEPTION 'checkpoint hold released by a completed checkpoint delete is immutable' USING ERRCODE='23514',CONSTRAINT='machine_checkpoint_cleanup_release_history';
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER machine_checkpoint_cleanup_release_history BEFORE UPDATE OR DELETE ON machine_checkpoint_reservations FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_cleanup_release();
-- A row trigger never fires for TRUNCATE: refuse it for both tables, with the
-- shared constraint name of 0082, from a function of its own so the 0082 guard
-- count is unchanged.
CREATE FUNCTION refuse_checkpoint_cleanup_history_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION '% history is retained and cannot be truncated', TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='retained_history_truncate';
END $$;
CREATE TRIGGER machine_checkpoint_cleanup_truncate BEFORE TRUNCATE ON machine_checkpoints FOR EACH STATEMENT EXECUTE FUNCTION refuse_checkpoint_cleanup_history_truncate();
CREATE TRIGGER machine_checkpoint_reservation_cleanup_truncate BEFORE TRUNCATE ON machine_checkpoint_reservations FOR EACH STATEMENT EXECUTE FUNCTION refuse_checkpoint_cleanup_history_truncate();

-- CD2: a collection row names exactly one authority, now also the completed
-- checkpoint delete of a checkpoint-deleted owner. Such a row may be created
-- only for the completed anchor of that machine on that node, the machine
-- deleted and released, never fenced, reboot-released, deleted by a machine
-- delete, cold-recovered or ordinarily cleaned, and with no checkpoint hold
-- left. It releases nothing; the immutability triggers of 0063 still apply.
-- disk_released_at is not read (CKP-38).
ALTER TABLE machine_reboot_collections ADD COLUMN checkpoint_cleanup_operation_id text UNIQUE REFERENCES machine_checkpoints(cleanup_operation_id);
ALTER TABLE machine_reboot_collections DROP CONSTRAINT machine_reboot_collections_one_authority;
ALTER TABLE machine_reboot_collections ADD CONSTRAINT machine_reboot_collections_one_authority CHECK(num_nonnulls(retirement_operation_id,cleanup_operation_id,deletion_operation_id,checkpoint_cleanup_operation_id)=1);
CREATE FUNCTION require_checkpoint_deleted_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.checkpoint_cleanup_operation_id IS NOT NULL AND NOT (
  EXISTS(SELECT 1 FROM machine_checkpoints a JOIN machines m ON m.id=a.machine_id WHERE a.cleanup_operation_id=NEW.checkpoint_cleanup_operation_id AND a.machine_id=NEW.machine_id AND a.node_id=NEW.node_id AND a.cleanup_receipt IS NOT NULL AND m.project_id=NEW.project_id AND m.node_id=NEW.node_id AND m.desired_state='deleted' AND m.observed_state='deleted')
  AND EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=NEW.machine_id AND r.node_id=NEW.node_id AND r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.reboot_storage_release_receipt IS NULL)
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_deletions d WHERE d.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_cold_recoveries k WHERE k.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups o JOIN machine_checkpoints c ON c.id=o.checkpoint_id WHERE c.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=NEW.machine_id AND h.released_at IS NULL)) THEN
  RAISE EXCEPTION 'checkpoint-deleted reboot collection requires the completed checkpoint delete of a released, never fenced machine' USING ERRCODE='23514',CONSTRAINT='reboot_checkpoint_deleted_collection_authority';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_checkpoint_deleted_collection_authority BEFORE INSERT ON machine_reboot_collections FOR EACH ROW EXECUTE FUNCTION require_checkpoint_deleted_reboot_collection();

-- CKP-118: a deleted owner has no checkpoint history (0086, decision B),
-- except a settled suspend abort (0095) or a disposed R4 suspend
-- (suspend_disposed, 0094, CKP-105 S5b) whose checkpoint reservation is
-- released: neither published anything, and the delete's completion released
-- the disposed hold. The host inventory (S5a, S5b) admits both settled
-- journals beside a completed delete. The deleted-owner collection trigger
-- is replaced with that exception; everything else is unchanged.
CREATE OR REPLACE FUNCTION require_deleted_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.deletion_operation_id IS NOT NULL AND NOT (
  EXISTS(SELECT 1 FROM machine_deletions d JOIN machines m ON m.id=d.machine_id WHERE d.operation_id=NEW.deletion_operation_id AND d.machine_id=NEW.machine_id AND d.node_id=NEW.node_id AND d.completed_at IS NOT NULL AND m.project_id=NEW.project_id AND m.desired_state='deleted' AND m.observed_state='deleted')
  AND EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=NEW.machine_id AND r.node_id=NEW.node_id AND r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.reboot_storage_release_receipt IS NULL)
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=NEW.machine_id AND (c.state NOT IN ('suspend_aborted','suspend_disposed') OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h WHERE h.checkpoint_id=c.id AND h.released_at IS NULL)))) THEN
  RAISE EXCEPTION 'deleted-owner reboot collection requires a completed deletion of a released, never fenced machine without checkpoint history' USING ERRCODE='23514',CONSTRAINT='reboot_deleted_collection_authority';
 END IF;
 RETURN NEW;
END $$;
