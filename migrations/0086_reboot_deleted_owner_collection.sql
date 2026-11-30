-- Typed reboot collection of a deleted owner (CKP-99, CKP-06 slice D1;
-- docs/reboot-deleted-owner-registration.md §3.4). A completed machine
-- delete releases the reservation and leaves the owner directory on the node
-- with the delete intent and receipt. Such an owner is never reboot-retired:
-- its collection authority is the completed machine_deletions row itself.
-- A collection row names exactly one authority: a completed reboot
-- retirement, an accepted ordinary cleanup (0067) or a completed deletion.
-- A deleted-owner row may be created only for the completed deletion of that
-- machine on that node, deleted and released, never fenced and without
-- checkpoint history (decision B). It releases nothing; the immutability
-- triggers of 0063 still apply. disk_released_at is not read (CKP-38).
ALTER TABLE machine_reboot_collections ADD COLUMN deletion_operation_id text UNIQUE REFERENCES machine_deletions(operation_id);
ALTER TABLE machine_reboot_collections DROP CONSTRAINT machine_reboot_collections_one_authority;
ALTER TABLE machine_reboot_collections ADD CONSTRAINT machine_reboot_collections_one_authority CHECK(num_nonnulls(retirement_operation_id,cleanup_operation_id,deletion_operation_id)=1);
CREATE FUNCTION require_deleted_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.deletion_operation_id IS NOT NULL AND NOT (
  EXISTS(SELECT 1 FROM machine_deletions d JOIN machines m ON m.id=d.machine_id WHERE d.operation_id=NEW.deletion_operation_id AND d.machine_id=NEW.machine_id AND d.node_id=NEW.node_id AND d.completed_at IS NOT NULL AND m.project_id=NEW.project_id AND m.desired_state='deleted' AND m.observed_state='deleted')
  AND EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=NEW.machine_id AND r.node_id=NEW.node_id AND r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.reboot_storage_release_receipt IS NULL)
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=NEW.machine_id)) THEN
  RAISE EXCEPTION 'deleted-owner reboot collection requires a completed deletion of a released, never fenced machine without checkpoint history' USING ERRCODE='23514',CONSTRAINT='reboot_deleted_collection_authority';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_deleted_collection_authority BEFORE INSERT ON machine_reboot_collections FOR EACH ROW EXECUTE FUNCTION require_deleted_reboot_collection();
-- A completed deletion is the bound authority of a deleted-owner
-- registration and collection: its receipt digest is as immutable as the
-- 0063 collection rows that bind it. CompleteDelete is the only writer and
-- updates a row exactly once, while completed_at is NULL; its replay never
-- updates. An incomplete row stays writable.
CREATE FUNCTION preserve_completed_machine_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.completed_at IS NOT NULL THEN
  RAISE EXCEPTION 'completed machine deletion is immutable' USING ERRCODE='23514',CONSTRAINT='machine_deletion_history';
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER machine_deletion_history BEFORE UPDATE OR DELETE ON machine_deletions FOR EACH ROW EXECUTE FUNCTION preserve_completed_machine_deletion();
-- A row trigger never fires for TRUNCATE: refuse it too, as 0082 does for
-- retained history (SEC-83), including a TRUNCATE ... CASCADE from machines,
-- with the same constraint name.
CREATE FUNCTION refuse_machine_deletion_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'completed machine deletions are retained and cannot be truncated' USING ERRCODE='23514',CONSTRAINT='retained_history_truncate';
END $$;
CREATE TRIGGER machine_deletion_no_truncate BEFORE TRUNCATE ON machine_deletions FOR EACH STATEMENT EXECUTE FUNCTION refuse_machine_deletion_truncate();
