-- Extends the 0047 reboot recovery fence to machine-scoped tables added by
-- 0048-0059. 0047 is unchanged. A fenced machine's checkpoint resume,
-- transition, ordinary recovery and publication retention history is immutable
-- authority until a later typed recovery action explicitly supports it.
-- Every lineage column of a row is resolved, on the new and the old row, and a
-- row whose lineage does not resolve to a machine is refused. Publication
-- deferral bookkeeping remains possible so that collection can record why a
-- fenced publication is not collected.
ALTER TABLE snapshot_publication_tombstones DROP CONSTRAINT snapshot_publication_tombstones_deferred_reason_check;
ALTER TABLE snapshot_publication_tombstones ADD CONSTRAINT snapshot_publication_tombstones_deferred_reason_check CHECK(deferred_reason IS NULL OR deferred_reason IN ('restore_reference','transfer_reference','upload_in_flight','collection_active','foreign_backend','backend_unavailable','reboot_fenced'));

-- Resolves one lineage reference to its machine, or NULL when the referenced
-- row does not exist.
CREATE FUNCTION reboot_fence_lineage_machine(kind text, ref text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE machine text;
BEGIN
 CASE kind
 WHEN 'machine' THEN SELECT m.id INTO machine FROM machines m WHERE m.id=ref;
 WHEN 'checkpoint' THEN SELECT c.machine_id INTO machine FROM machine_checkpoints c WHERE c.id=ref;
 WHEN 'resume_attempt' THEN SELECT a.machine_id INTO machine FROM checkpoint_resume_attempts a WHERE a.operation_id=ref;
 WHEN 'resume_retirement' THEN SELECT c.machine_id INTO machine FROM checkpoint_resume_retirements x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=ref;
 WHEN 'resume_disposal' THEN SELECT c.machine_id INTO machine FROM checkpoint_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=ref;
 WHEN 'transition_preparation' THEN SELECT x.machine_id INTO machine FROM checkpoint_transition_preparations x WHERE x.id=ref;
 WHEN 'transition_operation' THEN
  -- Execution grants name either the transition resume attempt itself or one
  -- of its lifecycle operations.
  SELECT a.machine_id INTO machine FROM checkpoint_transition_attempts x JOIN checkpoint_resume_attempts a ON a.operation_id=x.operation_id WHERE x.operation_id=ref;
  IF machine IS NULL THEN
   SELECT a.machine_id INTO machine FROM checkpoint_transition_lifecycle l JOIN checkpoint_resume_attempts a ON a.operation_id=l.resume_operation_id WHERE l.operation_id=ref;
  END IF;
 WHEN 'ordinary_recovery' THEN SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_recoveries x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=ref;
 WHEN 'ordinary_recovery_repair' THEN SELECT c.machine_id INTO machine FROM checkpoint_ordinary_recovery_repairs r JOIN checkpoint_ordinary_resume_recoveries x ON x.operation_id=r.recovery_operation_id JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE r.repair_id=ref;
 WHEN 'ordinary_disposal' THEN SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=ref;
 WHEN 'ordinary_cleanup' THEN SELECT c.machine_id INTO machine FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE x.operation_id=ref;
 WHEN 'publication' THEN SELECT d.source_machine_id INTO machine FROM snapshot_publications p JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE p.id=ref;
 WHEN 'tombstone' THEN SELECT d.source_machine_id INTO machine FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE t.operation_id=ref;
 END CASE;
 RETURN machine;
END $$;

-- Lists the machine of every lineage column of one row. A NULL element is an
-- unresolved lineage. Only the columns named optional may be NULL.
CREATE FUNCTION reboot_fence_history_lineage(tbl text, r jsonb) RETURNS text[] LANGUAGE plpgsql AS $$
DECLARE refs text[]; out text[]:='{}'; i integer; ref text;
BEGIN
 refs:=CASE tbl
  WHEN 'checkpoint_resume_attempts' THEN ARRAY[['machine','machine_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_resume_retirements' THEN ARRAY[['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_resume_retirement_executions' THEN ARRAY[['resume_retirement','retirement_operation_id']]
  WHEN 'checkpoint_resume_disposals' THEN ARRAY[['resume_retirement','retirement_operation_id'],['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_resume_disposal_executions' THEN ARRAY[['resume_disposal','disposal_operation_id']]
  WHEN 'checkpoint_resume_copy_releases' THEN ARRAY[['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_transition_preparations' THEN ARRAY[['machine','machine_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_transition_preparation_acceptances' THEN ARRAY[['transition_preparation','preparation_id']]
  WHEN 'checkpoint_transition_attempts' THEN ARRAY[['resume_attempt','operation_id'],['transition_preparation','preparation_id']]
  WHEN 'checkpoint_transition_lifecycle' THEN ARRAY[['resume_attempt','resume_operation_id'],['optional_resume_attempt','retired_resume_operation_id']]
  WHEN 'checkpoint_transition_execution_grants' THEN ARRAY[['transition_operation','operation_id']]
  WHEN 'checkpoint_transition_owner_observations' THEN ARRAY[['resume_attempt','resume_operation_id']]
  WHEN 'checkpoint_ordinary_resume_recoveries' THEN ARRAY[['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_ordinary_recovery_grants' THEN ARRAY[['ordinary_recovery','operation_id']]
  WHEN 'checkpoint_ordinary_recovery_repairs' THEN ARRAY[['ordinary_recovery','recovery_operation_id'],['optional_ordinary_recovery_repair','prior_repair_id']]
  WHEN 'checkpoint_ordinary_repair_grants' THEN ARRAY[['ordinary_recovery_repair','repair_id']]
  WHEN 'checkpoint_ordinary_resume_disposals' THEN ARRAY[['ordinary_recovery','recovery_operation_id'],['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_ordinary_disposal_grants' THEN ARRAY[['ordinary_disposal','operation_id']]
  WHEN 'checkpoint_ordinary_disposal_repairs' THEN ARRAY[['ordinary_disposal','disposal_operation_id']]
  WHEN 'checkpoint_ordinary_resume_cleanups' THEN ARRAY[['ordinary_disposal','disposal_operation_id'],['resume_attempt','resume_operation_id'],['checkpoint','checkpoint_id']]
  WHEN 'checkpoint_ordinary_cleanup_grants' THEN ARRAY[['ordinary_cleanup','operation_id']]
  WHEN 'checkpoint_ordinary_cleanup_repairs' THEN ARRAY[['ordinary_cleanup','cleanup_operation_id']]
  WHEN 'snapshot_publication_tombstones' THEN ARRAY[['publication','publication_id']]
  WHEN 'snapshot_publication_collection_assignments' THEN ARRAY[['publication','publication_id'],['tombstone','tombstone_operation_id']]
 END;
 IF refs IS NULL THEN
  RAISE EXCEPTION 'reboot fence has no machine lineage for %',tbl USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END IF;
 FOR i IN 1..array_length(refs,1) LOOP
  ref:=r->>refs[i][2];
  IF starts_with(refs[i][1],'optional_') THEN
   CONTINUE WHEN ref IS NULL;
   out:=array_append(out,reboot_fence_lineage_machine(substr(refs[i][1],10),ref));
  ELSE
   out:=array_append(out,reboot_fence_lineage_machine(refs[i][1],ref));
  END IF;
 END LOOP;
 RETURN out;
END $$;

-- The only writes allowed on fenced history. Each exception names one table
-- and operation and an exact column-level change, and is evaluated only after
-- every lineage of the old and new row resolved and its machines were locked.
-- A later typed recovery action (for example reboot storage collection
-- recording a checkpoint copy release) adds its narrow case here with CREATE
-- OR REPLACE, leaving lineage resolution, locking and the trigger unchanged.
CREATE FUNCTION reboot_fence_history_exception(tbl text, op text, old_row jsonb, new_row jsonb, fenced text[]) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 -- Publication collection records why a fenced publication is not collected
 -- and when it is rechecked; it changes nothing else.
 IF tbl='snapshot_publication_tombstones' AND op='UPDATE' THEN
  RETURN (new_row-ARRAY['deferred_reason','next_check_at'])=(old_row-ARRAY['deferred_reason','next_check_at'])
   AND new_row->>'deferred_reason' IS NOT DISTINCT FROM 'reboot_fenced'
   AND (new_row->>'next_check_at')::timestamptz>=(old_row->>'next_check_at')::timestamptz;
 END IF;
 RETURN false;
END $$;

CREATE FUNCTION reject_reboot_fenced_history_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE lineage text[]:='{}'; fenced text[]:='{}'; old_row jsonb; new_row jsonb; machine text;
BEGIN
 IF TG_OP<>'DELETE' THEN
  new_row:=to_jsonb(NEW);
  lineage:=lineage||reboot_fence_history_lineage(TG_TABLE_NAME,new_row);
 END IF;
 IF TG_OP<>'INSERT' THEN
  old_row:=to_jsonb(OLD);
  lineage:=lineage||reboot_fence_history_lineage(TG_TABLE_NAME,old_row);
 END IF;
 IF cardinality(lineage)=0 OR array_position(lineage,NULL) IS NOT NULL THEN
  RAISE EXCEPTION 'reboot fence cannot resolve the machine lineage of a % row',TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END IF;
 -- Serializes with reboot admission, which locks the machine FOR UPDATE.
 -- Machines are locked in id order.
 FOR machine IN SELECT DISTINCT x FROM unnest(lineage) x ORDER BY x LOOP
  PERFORM id FROM machines WHERE id=machine FOR SHARE;
  IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
   fenced:=array_append(fenced,machine);
  END IF;
 END LOOP;
 -- Anything but an exact TRUE (including NULL) is refused.
 IF cardinality(fenced)>0 AND reboot_fence_history_exception(TG_TABLE_NAME,TG_OP,old_row,new_row,fenced) IS NOT TRUE THEN
  RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER reboot_fence_checkpoint_resume_attempts BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_attempts FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_retirements BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_retirements FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_retirement_executions BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_retirement_executions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_disposals BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_disposals FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_disposal_executions BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_disposal_executions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_resume_copy_releases BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_resume_copy_releases FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_preparations BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_preparations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_preparation_acceptances BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_preparation_acceptances FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_attempts BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_attempts FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_lifecycle BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_lifecycle FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_execution_grants BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_execution_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_transition_owner_observations BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_owner_observations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_recoveries BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_resume_recoveries FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_recovery_grants BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_recovery_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_recovery_repairs BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_recovery_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_repair_grants BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_repair_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_disposals BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_resume_disposals FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_disposal_grants BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_disposal_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_disposal_repairs BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_disposal_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_resume_cleanups BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_resume_cleanups FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_cleanup_grants BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_cleanup_grants FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_checkpoint_ordinary_cleanup_repairs BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_ordinary_cleanup_repairs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_snapshot_publication_tombstones BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_tombstones FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
CREATE TRIGGER reboot_fence_snapshot_publication_collection_assignments BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_collection_assignments FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_history_write();
