-- A failed ordinary launch has a distinct terminal drain and disposal history.
-- Never insert a synthetic never-launched retirement to release its copy.
CREATE TABLE checkpoint_ordinary_resume_disposals (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 recovery_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_ordinary_resume_recoveries(operation_id),
 resume_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 copy_disk_mib bigint NOT NULL CHECK(copy_disk_mib>0 AND copy_disk_mib<=1099511627776),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=262144),
 preparation_request jsonb CHECK(preparation_request IS NULL OR (jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=262144)),
 result jsonb CHECK(result IS NULL OR (jsonb_typeof(result)='object' AND octet_length(result::text)<=262144)),
 completed_at timestamptz,
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE TABLE checkpoint_ordinary_disposal_grants (
 operation_id text NOT NULL REFERENCES checkpoint_ordinary_resume_disposals(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object' AND octet_length(request::text)<=262144),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object' AND octet_length(execution::text)<=262144),
 grant_body jsonb NOT NULL CHECK(jsonb_typeof(grant_body)='object' AND octet_length(grant_body::text)<=4096),
 PRIMARY KEY(operation_id,sequence)
);
CREATE TRIGGER ordinary_disposal_grants_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_disposal_grants FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();
CREATE FUNCTION preserve_ordinary_resume_disposal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ordinary disposal history is retained' USING ERRCODE='23514'; END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_request','result','completed_at'])<>(to_jsonb(OLD)-ARRAY['preparation_request','result','completed_at']) OR (OLD.result IS NOT NULL AND NEW IS DISTINCT FROM OLD) THEN
  RAISE EXCEPTION 'immutable ordinary disposal authority' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ordinary_disposal_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_resume_disposals FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_resume_disposal();
