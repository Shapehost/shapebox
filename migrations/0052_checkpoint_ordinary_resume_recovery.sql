-- Ordinary launches with no accepted resume result need their own fenced
-- recovery authority. Admission is not exit evidence or reservation release.
CREATE TABLE checkpoint_ordinary_resume_recoveries (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 resume_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=131072),
 admitted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION preserve_checkpoint_ordinary_resume_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'ordinary resume recovery authority is retained' USING ERRCODE='23514';
 END IF;
 IF NEW.operation_id IS DISTINCT FROM OLD.operation_id
 OR NEW.resume_operation_id IS DISTINCT FROM OLD.resume_operation_id
 OR NEW.checkpoint_id IS DISTINCT FROM OLD.checkpoint_id
 OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
 OR NEW.command_sha256 IS DISTINCT FROM OLD.command_sha256
 OR NEW.command IS DISTINCT FROM OLD.command
 OR NEW.admitted_at IS DISTINCT FROM OLD.admitted_at THEN
  RAISE EXCEPTION 'immutable ordinary resume recovery authority' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_ordinary_resume_recovery_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_resume_recoveries FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_ordinary_resume_recovery();

ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning','resume_recovering'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','resume_recovering');
