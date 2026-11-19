-- Typed reboot collection of a cleaned ordinary owner. An accepted ordinary
-- source cleanup deletes its machine and releases every reservation, but the
-- owner directory on the node keeps the protected cleanup history. Such an
-- owner is never reboot-retired: its collection authority is the accepted
-- cleanup itself. Each collection row names exactly one authority, a completed
-- reboot retirement or an accepted cleanup, and a cleaned-owner row may be
-- created only for an accepted cleanup of that machine, released and never
-- fenced. It releases nothing; the immutability triggers of 0063 still apply.
ALTER TABLE machine_reboot_collections ALTER COLUMN retirement_operation_id DROP NOT NULL;
ALTER TABLE machine_reboot_collections ADD COLUMN cleanup_operation_id text UNIQUE REFERENCES checkpoint_ordinary_resume_cleanups(operation_id);
ALTER TABLE machine_reboot_collections ADD CONSTRAINT machine_reboot_collections_one_authority CHECK(num_nonnulls(retirement_operation_id,cleanup_operation_id)=1);
CREATE FUNCTION require_cleaned_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.cleanup_operation_id IS NOT NULL AND NOT (
  EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.cleanup_operation_id AND c.machine_id=NEW.machine_id AND c.project_id=NEW.project_id AND x.result IS NOT NULL)
  AND EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=NEW.machine_id AND r.node_id=NEW.node_id AND r.released_at IS NOT NULL AND r.disk_released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.reboot_storage_release_receipt IS NULL)
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=NEW.machine_id)) THEN
  RAISE EXCEPTION 'cleaned-owner reboot collection requires an accepted ordinary cleanup of a released, never fenced machine' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_cleaned_collection_authority BEFORE INSERT ON machine_reboot_collections FOR EACH ROW EXECUTE FUNCTION require_cleaned_reboot_collection();
