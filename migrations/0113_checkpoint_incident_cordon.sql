-- Only a transition created by this completion can identify its cordon.
-- Legacy fences have no sequence. Do not infer it from actor or timestamps.
ALTER TABLE checkpoint_damage_fences
 ADD COLUMN incident_sequence bigint,
 ADD FOREIGN KEY (node_id,incident_sequence) REFERENCES node_maintenance_transitions(node_id,sequence),
 ADD UNIQUE (node_id,incident_sequence),
 ADD CHECK (incident_sequence IS NULL OR
   (receipt IS NOT NULL AND class IN ('d4_substituted','d7_invalid_provenance')));

-- Bind the sequence once, with the receipt. Retain the 0096 deletion guard.
CREATE OR REPLACE FUNCTION guard_checkpoint_damage_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint damage fences are retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])<>(to_jsonb(OLD)-ARRAY['incident_sequence','receipt','completed_at','deletion_operation_id','deletion_requested_at'])
  OR (OLD.receipt IS NOT NULL AND (NEW.incident_sequence IS DISTINCT FROM OLD.incident_sequence OR NEW.receipt IS DISTINCT FROM OLD.receipt OR NEW.completed_at IS DISTINCT FROM OLD.completed_at))
  OR (OLD.deletion_operation_id IS NOT NULL AND (NEW.deletion_operation_id IS DISTINCT FROM OLD.deletion_operation_id OR NEW.deletion_requested_at IS DISTINCT FROM OLD.deletion_requested_at)) THEN
  RAISE EXCEPTION 'checkpoint damage fence records are immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
