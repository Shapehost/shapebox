-- Disposal is separate from the immutable retirement and current resume pointer.
CREATE TABLE checkpoint_resume_disposals (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 retirement_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_resume_retirements(operation_id),
 resume_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 reservation_kind text NOT NULL CHECK(reservation_kind IN ('checkpoint_initial','attempt_additional')),
 copy_disk_mib bigint NOT NULL CHECK(copy_disk_mib>0 AND copy_disk_mib<=1099511627776),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=1048576),
 preparation_request jsonb CHECK(jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=1048576),
 result jsonb CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=1048576),
 completed_at timestamptz,
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE UNIQUE INDEX checkpoint_resume_disposal_pending ON checkpoint_resume_disposals(checkpoint_id) WHERE completed_at IS NULL;
CREATE TABLE checkpoint_resume_disposal_executions (
 disposal_operation_id text NOT NULL REFERENCES checkpoint_resume_disposals(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object' AND octet_length(request::text)<=1048576),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object' AND octet_length(execution::text)<=1048576),
 PRIMARY KEY(disposal_operation_id,sequence),
 UNIQUE(disposal_operation_id,execution_sha256)
);
CREATE TRIGGER checkpoint_disposal_execution_history BEFORE UPDATE OR DELETE ON checkpoint_resume_disposal_executions FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
CREATE FUNCTION preserve_checkpoint_disposal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'disposal history is retained' USING ERRCODE='23514'; END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_request','result','completed_at'])<>(to_jsonb(OLD)-ARRAY['preparation_request','result','completed_at']) OR
    (OLD.result IS NOT NULL AND NEW IS DISTINCT FROM OLD)
 THEN RAISE EXCEPTION 'immutable disposal identity' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_disposal_history BEFORE UPDATE OR DELETE ON checkpoint_resume_disposals FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_disposal();

-- Successful retry copies are independent allocations too. Only exact terminal
-- collection/cleanup can release them; failed copies still require disposal.
CREATE TABLE checkpoint_resume_copy_releases (
 resume_operation_id text PRIMARY KEY REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 release_operation_id text NOT NULL REFERENCES operations(id),
 copy_disk_mib bigint NOT NULL CHECK(copy_disk_mib>0 AND copy_disk_mib<=1099511627776),
 receipt jsonb NOT NULL CHECK(jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=4194304),
 completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER checkpoint_resume_copy_release_history BEFORE UPDATE OR DELETE ON checkpoint_resume_copy_releases FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
