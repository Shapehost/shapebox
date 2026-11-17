-- An explicit repair generation can refer to any actually issued exact disposal
-- execution; skipped undelivered generations never fabricate helper history.
CREATE TABLE checkpoint_ordinary_disposal_repairs (
 repair_id text PRIMARY KEY REFERENCES operations(id),
 disposal_operation_id text NOT NULL REFERENCES checkpoint_ordinary_resume_disposals(operation_id),
 generation integer NOT NULL CHECK(generation BETWEEN 1 AND 16),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 prior_execution_sha256 text NOT NULL CHECK(prior_execution_sha256 ~ '^[0-9a-f]{64}$'),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 preparation_request jsonb CHECK(preparation_request IS NULL OR (jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=262144)),
 outcome text CHECK(outcome IS NULL OR outcome IN ('completed','superseded')),
 terminal_result_sha256 text CHECK(terminal_result_sha256 IS NULL OR terminal_result_sha256 ~ '^[0-9a-f]{64}$'),
 UNIQUE(disposal_operation_id,generation),
 CHECK((outcome IS NULL)=(terminal_result_sha256 IS NULL))
);
CREATE FUNCTION preserve_ordinary_disposal_repair() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ordinary disposal repair history is retained' USING ERRCODE='23514'; END IF;
 IF (to_jsonb(NEW)-ARRAY['preparation_request','outcome','terminal_result_sha256'])<>(to_jsonb(OLD)-ARRAY['preparation_request','outcome','terminal_result_sha256']) OR (OLD.outcome IS NOT NULL AND NEW IS DISTINCT FROM OLD) THEN
  RAISE EXCEPTION 'immutable ordinary disposal repair authority' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ordinary_disposal_repair_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_disposal_repairs FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_disposal_repair();
