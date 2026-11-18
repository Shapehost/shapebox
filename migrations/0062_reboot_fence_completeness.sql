-- Extends the 0047 reboot recovery fence to machine-scoped tables added by
-- 0048-0059. 0047 is unchanged. A fenced machine's checkpoint resume,
-- transition, ordinary recovery and publication retention history is immutable
-- authority until a later typed recovery action explicitly supports it.
-- Rows whose lineage does not resolve to a machine are left to their foreign
-- keys. Publication deferral bookkeeping remains possible so that collection
-- can record why a fenced publication is not collected.
ALTER TABLE snapshot_publication_tombstones DROP CONSTRAINT snapshot_publication_tombstones_deferred_reason_check;
ALTER TABLE snapshot_publication_tombstones ADD CONSTRAINT snapshot_publication_tombstones_deferred_reason_check CHECK(deferred_reason IS NULL OR deferred_reason IN ('restore_reference','transfer_reference','upload_in_flight','collection_active','foreign_backend','backend_unavailable','reboot_fenced'));

CREATE FUNCTION reject_reboot_fenced_history_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE machine text;
BEGIN
 CASE TG_TABLE_NAME
 WHEN 'checkpoint_resume_attempts','checkpoint_transition_preparations' THEN machine:=NEW.machine_id;
 WHEN 'checkpoint_resume_retirements','checkpoint_resume_disposals','checkpoint_resume_copy_releases','checkpoint_ordinary_resume_recoveries','checkpoint_ordinary_resume_disposals','checkpoint_ordinary_resume_cleanups' THEN
  SELECT c.machine_id INTO machine FROM machine_checkpoints c WHERE c.id=NEW.checkpoint_id;
 WHEN 'checkpoint_resume_retirement_executions' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_resume_retirements x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.retirement_operation_id;
 WHEN 'checkpoint_resume_disposal_executions' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.disposal_operation_id;
 WHEN 'checkpoint_transition_preparation_acceptances' THEN
  SELECT x.machine_id INTO machine FROM checkpoint_transition_preparations x WHERE x.id=NEW.preparation_id;
 WHEN 'checkpoint_transition_attempts' THEN
  SELECT a.machine_id INTO machine FROM checkpoint_resume_attempts a WHERE a.operation_id=NEW.operation_id;
 WHEN 'checkpoint_transition_lifecycle','checkpoint_transition_owner_observations' THEN
  SELECT a.machine_id INTO machine FROM checkpoint_resume_attempts a WHERE a.operation_id=NEW.resume_operation_id;
 WHEN 'checkpoint_transition_execution_grants' THEN
  -- Execution grants name either the transition resume attempt itself or one
  -- of its lifecycle operations.
  SELECT a.machine_id INTO machine FROM checkpoint_resume_attempts a WHERE a.operation_id=NEW.operation_id;
  IF machine IS NULL THEN
   SELECT a.machine_id INTO machine FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=NEW.operation_id;
  END IF;
 WHEN 'checkpoint_ordinary_recovery_grants' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_recoveries x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.operation_id;
 WHEN 'checkpoint_ordinary_recovery_repairs' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_recoveries x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.recovery_operation_id;
 WHEN 'checkpoint_ordinary_repair_grants' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_recovery_repairs r JOIN checkpoint_ordinary_resume_recoveries x ON x.operation_id=r.recovery_operation_id JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE r.repair_id=NEW.repair_id;
 WHEN 'checkpoint_ordinary_disposal_grants' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.operation_id;
 WHEN 'checkpoint_ordinary_disposal_repairs' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.disposal_operation_id;
 WHEN 'checkpoint_ordinary_cleanup_grants' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.operation_id;
 WHEN 'checkpoint_ordinary_cleanup_repairs' THEN
  SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=NEW.cleanup_operation_id;
 WHEN 'snapshot_publication_tombstones','snapshot_publication_collection_assignments' THEN
  SELECT d.source_machine_id INTO machine FROM snapshot_publications p JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE p.id=NEW.publication_id;
 ELSE
  RAISE EXCEPTION 'reboot fence has no machine lineage for %',TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END CASE;
 IF machine IS NULL THEN RETURN NEW; END IF;
 -- Serializes with reboot admission, which locks the machine FOR UPDATE.
 PERFORM id FROM machines WHERE id=machine FOR SHARE;
 IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
  -- Nested: PL/pgSQL resolves every field named in one condition, and only
  -- tombstones have these columns.
  IF TG_TABLE_NAME='snapshot_publication_tombstones' AND TG_OP='UPDATE' THEN
   IF (to_jsonb(NEW)-ARRAY['deferred_reason','next_check_at'])=(to_jsonb(OLD)-ARRAY['deferred_reason','next_check_at'])
    AND NEW.deferred_reason='reboot_fenced' AND NEW.next_check_at>=OLD.next_check_at THEN
    RETURN NEW;
   END IF;
  END IF;
  RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER reboot_fence_checkpoint_resume_attempts BEFORE INSERT OR UPDATE ON checkpoint_resume_attempts FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_retirements BEFORE INSERT OR UPDATE ON checkpoint_resume_retirements FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_retirement_executions BEFORE INSERT OR UPDATE ON checkpoint_resume_retirement_executions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_disposals BEFORE INSERT OR UPDATE ON checkpoint_resume_disposals FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_disposal_executions BEFORE INSERT OR UPDATE ON checkpoint_resume_disposal_executions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_copy_releases BEFORE INSERT OR UPDATE ON checkpoint_resume_copy_releases FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_preparations BEFORE INSERT OR UPDATE ON checkpoint_transition_preparations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_preparation_acceptances BEFORE INSERT OR UPDATE ON checkpoint_transition_preparation_acceptances FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_attempts BEFORE INSERT OR UPDATE ON checkpoint_transition_attempts FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_lifecycle BEFORE INSERT OR UPDATE ON checkpoint_transition_lifecycle FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_execution_grants BEFORE INSERT OR UPDATE ON checkpoint_transition_execution_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_owner_observations BEFORE INSERT OR UPDATE ON checkpoint_transition_owner_observations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_recoveries BEFORE INSERT OR UPDATE ON checkpoint_ordinary_resume_recoveries FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_recovery_grants BEFORE INSERT OR UPDATE ON checkpoint_ordinary_recovery_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_recovery_repairs BEFORE INSERT OR UPDATE ON checkpoint_ordinary_recovery_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_repair_grants BEFORE INSERT OR UPDATE ON checkpoint_ordinary_repair_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_disposals BEFORE INSERT OR UPDATE ON checkpoint_ordinary_resume_disposals FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_disposal_grants BEFORE INSERT OR UPDATE ON checkpoint_ordinary_disposal_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_disposal_repairs BEFORE INSERT OR UPDATE ON checkpoint_ordinary_disposal_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_cleanups BEFORE INSERT OR UPDATE ON checkpoint_ordinary_resume_cleanups FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_cleanup_grants BEFORE INSERT OR UPDATE ON checkpoint_ordinary_cleanup_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_cleanup_repairs BEFORE INSERT OR UPDATE ON checkpoint_ordinary_cleanup_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_snapshot_publication_tombstones BEFORE INSERT OR UPDATE ON snapshot_publication_tombstones FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_snapshot_publication_collection_assignments BEFORE INSERT OR UPDATE ON snapshot_publication_collection_assignments FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
