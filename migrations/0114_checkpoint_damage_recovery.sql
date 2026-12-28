-- Record one successor against an already completed fence. Never infer a
-- request from historical damage. Preserve the source and checkpoint holds.
ALTER TABLE checkpoint_damage_fences
 ADD COLUMN recovery_operation_id text UNIQUE REFERENCES operations(id),
 ADD COLUMN recovery_requested_by text REFERENCES auth_users(id),
 ADD COLUMN recovery_command jsonb,
 ADD COLUMN recovery_sha256 text,
 ADD COLUMN recovery_source_disk_mib bigint,
 ADD CHECK (num_nonnulls(recovery_operation_id,recovery_requested_by,recovery_command,recovery_sha256,recovery_source_disk_mib) IN (0,5)),
 ADD CHECK (recovery_operation_id IS NULL OR (
   receipt IS NOT NULL AND deletion_operation_id IS NULL AND disk_data_preserved
   AND recovery_operation_id NOT IN (operation_id,resume_operation_id)
   AND recovery_sha256 ~ '^[0-9a-f]{64}$'
   AND recovery_source_disk_mib BETWEEN 1 AND 1099511627776
   AND octet_length(recovery_command::text)<=524288
   AND recovery_command #> '{recovery,candidate,fence}' IS NOT DISTINCT FROM receipt
   AND recovery_command #>> '{recovery,candidate,identity,operation_id}' IS NOT DISTINCT FROM recovery_operation_id
   AND recovery_command #>> '{machine,operation_id}' IS NOT DISTINCT FROM recovery_operation_id
   AND recovery_command #>> '{machine,machine_id}' IS NOT DISTINCT FROM machine_id
   AND recovery_command #>> '{machine,node_id}' IS NOT DISTINCT FROM node_id
   AND recovery_command #>> '{machine,reserved_disk_mib}' IS NOT DISTINCT FROM recovery_source_disk_mib::text
 ));

CREATE OR REPLACE FUNCTION guard_checkpoint_damage_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint damage fences are retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])<>(to_jsonb(OLD)-ARRAY['recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])
  OR (NEW.recovery_operation_id IS NOT NULL AND OLD.receipt IS NULL)
  OR (OLD.recovery_operation_id IS NOT NULL AND
      ROW(NEW.recovery_operation_id,NEW.recovery_requested_by,NEW.recovery_command,NEW.recovery_sha256,NEW.recovery_source_disk_mib)
      IS DISTINCT FROM ROW(OLD.recovery_operation_id,OLD.recovery_requested_by,OLD.recovery_command,OLD.recovery_sha256,OLD.recovery_source_disk_mib))
  OR (OLD.receipt IS NOT NULL AND (NEW.incident_sequence IS DISTINCT FROM OLD.incident_sequence OR NEW.receipt IS DISTINCT FROM OLD.receipt OR NEW.completed_at IS DISTINCT FROM OLD.completed_at))
  OR (OLD.deletion_operation_id IS NOT NULL AND (NEW.deletion_operation_id IS DISTINCT FROM OLD.deletion_operation_id OR NEW.deletion_requested_at IS DISTINCT FROM OLD.deletion_requested_at)) THEN
  RAISE EXCEPTION 'checkpoint damage fence records are immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

-- A recovery may only be added by updating an existing fence.
CREATE FUNCTION refuse_initial_damage_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'recovery requires a prior fence' USING ERRCODE='23514';
END $$;
CREATE TRIGGER checkpoint_damage_recovery_requires_fence BEFORE INSERT ON checkpoint_damage_fences
 FOR EACH ROW WHEN (NEW.recovery_operation_id IS NOT NULL) EXECUTE FUNCTION refuse_initial_damage_recovery();
