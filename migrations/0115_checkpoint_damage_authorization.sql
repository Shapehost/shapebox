-- Record the first committed authorization on an existing, immutable
-- recovery request. Never infer issuance for an older pending request.
ALTER TABLE checkpoint_damage_fences
 ADD COLUMN recovery_authorized_at timestamptz,
 ADD CHECK (recovery_authorized_at IS NULL OR (
    recovery_operation_id IS NOT NULL AND completed_at IS NOT NULL
    AND isfinite(recovery_authorized_at) AND recovery_authorized_at >= completed_at
 ));

CREATE OR REPLACE FUNCTION guard_checkpoint_damage_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint damage fences are retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['recovery_authorized_at','recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])<>(to_jsonb(OLD)-ARRAY['recovery_authorized_at','recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])
  OR (OLD.recovery_authorized_at IS NOT NULL AND NEW.recovery_authorized_at IS DISTINCT FROM OLD.recovery_authorized_at)
  OR (OLD.recovery_authorized_at IS NULL AND NEW.recovery_authorized_at IS NOT NULL AND (
      OLD.recovery_operation_id IS NULL OR NEW.recovery_authorized_at > clock_timestamp()
      OR (OLD.recovery_command #>> '{recovery,candidate,issued_at}')::timestamptz IS NULL
      OR NEW.recovery_authorized_at < (OLD.recovery_command #>> '{recovery,candidate,issued_at}')::timestamptz))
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
