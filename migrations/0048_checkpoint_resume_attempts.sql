-- Historical resume identities and retained storage survive replacement of the
-- checkpoint's current resume pointer. No retirement is inferred on upgrade.
CREATE TABLE checkpoint_resume_attempts (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=1048576),
 resume_receipt jsonb CHECK(jsonb_typeof(resume_receipt)='object' AND octet_length(resume_receipt::text)<=1048576),
 -- The first target copy is included in machine_checkpoint_reservations.
 -- Every later attempt is an additional full copy; no automatic release.
 additional_disk_mib bigint NOT NULL DEFAULT 0 CHECK(additional_disk_mib>=0 AND additional_disk_mib<=1099511627776),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO checkpoint_resume_attempts(operation_id,checkpoint_id,project_id,machine_id,node_id,issuer_id,command,resume_receipt,created_at)
 SELECT resume_operation_id,id,project_id,machine_id,node_id,resume_issuer_id,resume_command,resume_receipt,created_at
 FROM machine_checkpoints WHERE resume_operation_id IS NOT NULL;
CREATE TABLE checkpoint_resume_retirements (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 resume_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=1048576),
 preparation_request jsonb CHECK(jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=1048576),
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=1048576),
 retry_ownership jsonb CHECK(jsonb_typeof(retry_ownership)='object' AND octet_length(retry_ownership::text)<=1048576),
 completed_at timestamptz,
 CHECK((result IS NULL)=(completed_at IS NULL)),
 CHECK((result IS NULL)=(retry_ownership IS NULL))
);
CREATE FUNCTION preserve_checkpoint_resume_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'resume history is retained' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='checkpoint_resume_attempts' THEN
  IF (to_jsonb(NEW)-'resume_receipt')<>(to_jsonb(OLD)-'resume_receipt') OR
     (OLD.resume_receipt IS NOT NULL AND NEW.resume_receipt IS DISTINCT FROM OLD.resume_receipt)
  THEN RAISE EXCEPTION 'immutable resume attempt' USING ERRCODE='23514'; END IF;
 ELSE
  IF (to_jsonb(NEW)-ARRAY['preparation_request','result','retry_ownership','completed_at'])<>(to_jsonb(OLD)-ARRAY['preparation_request','result','retry_ownership','completed_at']) OR
     (OLD.result IS NOT NULL AND NEW IS DISTINCT FROM OLD)
  THEN RAISE EXCEPTION 'immutable resume retirement' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_attempt_history BEFORE UPDATE OR DELETE ON checkpoint_resume_attempts FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_resume_history();
CREATE TRIGGER checkpoint_retirement_history BEFORE UPDATE OR DELETE ON checkpoint_resume_retirements FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_resume_history();
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable');

CREATE TABLE checkpoint_resume_retirement_executions (
 retirement_operation_id text NOT NULL REFERENCES checkpoint_resume_retirements(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object' AND octet_length(request::text)<=1048576),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object' AND octet_length(execution::text)<=1048576),
 PRIMARY KEY(retirement_operation_id,sequence),
 UNIQUE(retirement_operation_id,execution_sha256)
);
CREATE FUNCTION immutable_checkpoint_execution() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable resume execution authorization' USING ERRCODE='23514'; END $$;
CREATE TRIGGER checkpoint_execution_history BEFORE UPDATE OR DELETE ON checkpoint_resume_retirement_executions FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
