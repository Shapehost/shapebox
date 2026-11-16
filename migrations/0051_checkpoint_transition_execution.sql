-- Version-3 transitions retain the ordinary immutable resume-attempt allocation.
-- Additional target storage remains charged by checkpoint_resume_attempts until
-- an exact typed disposal/collection release is committed, never by observation.
CREATE TABLE checkpoint_transition_attempts (
 operation_id text PRIMARY KEY REFERENCES checkpoint_resume_attempts(operation_id),
 preparation_id text NOT NULL UNIQUE REFERENCES checkpoint_transition_preparations(id),
 policy_id text NOT NULL REFERENCES checkpoint_transition_policies(id),
 transition_id text NOT NULL UNIQUE CHECK(transition_id ~ '^[0-9a-f]{32}$'),
 preparation_request jsonb CHECK(jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=1048576),
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=1048576),
 completed_at timestamptz,
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE TABLE checkpoint_transition_lifecycle (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 resume_operation_id text NOT NULL REFERENCES checkpoint_transition_attempts(operation_id),
 kind text NOT NULL CHECK(kind IN ('dead_exit','never_launched','ambiguous','disposal','ambiguous_disposal','predecessor_disposal','collection','cleanup')),
 retired_resume_operation_id text REFERENCES checkpoint_resume_attempts(operation_id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=1048576),
 preparation_request jsonb CHECK(jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=1048576),
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=1048576),
 completed_at timestamptz,
 CHECK((kind='predecessor_disposal')=(retired_resume_operation_id IS NOT NULL)),
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE UNIQUE INDEX checkpoint_transition_lifecycle_once ON checkpoint_transition_lifecycle(resume_operation_id,kind) WHERE retired_resume_operation_id IS NULL;
CREATE UNIQUE INDEX checkpoint_transition_predecessor_once ON checkpoint_transition_lifecycle(retired_resume_operation_id) WHERE retired_resume_operation_id IS NOT NULL;
CREATE FUNCTION preserve_checkpoint_transition_execution() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'transition history is retained' USING ERRCODE='23514'; END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_request','result','completed_at'])<>(to_jsonb(OLD)-ARRAY['preparation_request','result','completed_at']) OR
    (OLD.result IS NOT NULL AND NEW IS DISTINCT FROM OLD)
 THEN RAISE EXCEPTION 'immutable transition history' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_transition_attempt_history BEFORE UPDATE OR DELETE ON checkpoint_transition_attempts FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_transition_execution();
CREATE TRIGGER checkpoint_transition_lifecycle_history BEFORE UPDATE OR DELETE ON checkpoint_transition_lifecycle FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_transition_execution();
CREATE TABLE checkpoint_transition_execution_grants (
 operation_id text NOT NULL REFERENCES operations(id),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object' AND octet_length(execution::text)<=1048576),
 authorized_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(operation_id,execution_sha256),
 CHECK(expires_at>authorized_at AND expires_at<=authorized_at+interval '30 seconds')
);
CREATE TRIGGER checkpoint_transition_execution_immutable BEFORE UPDATE OR DELETE ON checkpoint_transition_execution_grants FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','transition_cleaning');

-- Read-only terminal observations cannot release allocations. Each challenge is
-- immutable, and at most one exact terminal owner is accepted per transition.
CREATE TABLE checkpoint_transition_owner_observations (
 challenge_id text PRIMARY KEY CHECK(challenge_id ~ '^[0-9a-f]{32}$'),
 resume_operation_id text NOT NULL REFERENCES checkpoint_transition_attempts(operation_id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 preparation_request jsonb NOT NULL CHECK(jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=1048576),
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=1048576),
 completed_at timestamptz,
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE UNIQUE INDEX checkpoint_transition_owner_observed_once ON checkpoint_transition_owner_observations(resume_operation_id) WHERE result IS NOT NULL;
CREATE TRIGGER checkpoint_transition_owner_observation_history BEFORE UPDATE OR DELETE ON checkpoint_transition_owner_observations FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_transition_execution();

CREATE FUNCTION preserve_checkpoint_transition_observation_request() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.preparation_request IS DISTINCT FROM OLD.preparation_request THEN
  RAISE EXCEPTION 'immutable transition observation challenge' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_transition_owner_observation_request BEFORE UPDATE ON checkpoint_transition_owner_observations FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_transition_observation_request();
