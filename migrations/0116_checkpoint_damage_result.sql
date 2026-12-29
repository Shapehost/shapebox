-- Store the helper's historical startup result without changing the
-- suspended assignment or releasing any storage. The Go reader validates
-- the full typed result. JSONB text includes additional whitespace.
ALTER TABLE checkpoint_damage_fences
 ADD COLUMN recovery_result jsonb,
 ADD COLUMN recovery_recorded_at timestamptz,
 ADD CHECK ((recovery_result IS NULL) = (recovery_recorded_at IS NULL)),
 ADD CHECK (recovery_result IS NULL OR (
    recovery_authorized_at IS NOT NULL AND isfinite(recovery_recorded_at)
    AND recovery_recorded_at >= recovery_authorized_at
    AND octet_length(recovery_result::text) <= 131072
    AND recovery_result->'version' = '1'::jsonb
    AND recovery_result->'process_state_lost' = 'true'::jsonb
    AND recovery_result->'command' = recovery_command->'recovery'
    AND recovery_result #>> '{status,state}' = 'running'
    AND recovery_result #>> '{status,operation_id}' = recovery_operation_id
    AND recovery_result #>> '{runtime,operation_id}' = recovery_operation_id
    AND recovery_result #>> '{status,command_sha256}' = recovery_sha256
    AND recovery_result #>> '{runtime,command_sha256}' = recovery_sha256
    AND recovery_result #>> '{runtime,host_boot_id}' = recovery_result #>> '{current_compatibility,host_boot_id}'
    AND (recovery_result #>> '{status,started_at}')::timestamptz >= recovery_authorized_at
    AND (recovery_result->>'completed_at')::timestamptz >= (recovery_result #>> '{status,started_at}')::timestamptz
    AND (recovery_result->>'completed_at')::timestamptz <= recovery_recorded_at
 ) IS TRUE);

CREATE OR REPLACE FUNCTION guard_checkpoint_damage_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint damage fences are retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['recovery_result','recovery_recorded_at','recovery_authorized_at','recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])<>(to_jsonb(OLD)-ARRAY['recovery_result','recovery_recorded_at','recovery_authorized_at','recovery_operation_id','recovery_requested_by','recovery_command','recovery_sha256','recovery_source_disk_mib','incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])
  OR (OLD.recovery_result IS NOT NULL AND
      ROW(NEW.recovery_result,NEW.recovery_recorded_at) IS DISTINCT FROM ROW(OLD.recovery_result,OLD.recovery_recorded_at))
  OR (OLD.recovery_result IS NULL AND NEW.recovery_result IS NOT NULL AND
      (OLD.recovery_authorized_at IS NULL OR NEW.recovery_recorded_at > clock_timestamp()))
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
