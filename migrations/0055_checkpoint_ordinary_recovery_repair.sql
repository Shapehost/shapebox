-- Explicit repair is a separate operator-authorized immutable generation.
-- Neither an intent nor a repair grant releases original recovery holds.
CREATE TABLE checkpoint_ordinary_recovery_repairs (
 repair_id text PRIMARY KEY REFERENCES operations(id),
 recovery_operation_id text NOT NULL REFERENCES checkpoint_ordinary_resume_recoveries(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 issuer_id text NOT NULL,
 prior_execution_sha256 text NOT NULL CHECK(prior_execution_sha256 ~ '^[0-9a-f]{64}$'),
 prior_repair_id text REFERENCES checkpoint_ordinary_recovery_repairs(repair_id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=131072),
 preparation_request jsonb CHECK(preparation_request IS NULL OR (jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=262144)),
 result jsonb CHECK(result IS NULL OR (jsonb_typeof(result)='object' AND octet_length(result::text)<=262144)),
 UNIQUE(recovery_operation_id,sequence),
 CHECK(prior_repair_id IS NULL OR prior_repair_id<>repair_id)
);
CREATE TABLE checkpoint_ordinary_repair_grants (
 repair_id text NOT NULL REFERENCES checkpoint_ordinary_recovery_repairs(repair_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object'),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object'),
 grant_body jsonb NOT NULL CHECK(jsonb_typeof(grant_body)='object'),
 PRIMARY KEY(repair_id,sequence)
);
CREATE FUNCTION preserve_ordinary_recovery_repair() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' OR TG_TABLE_NAME='checkpoint_ordinary_repair_grants' THEN
  RAISE EXCEPTION 'ordinary recovery repair history is immutable' USING ERRCODE='23514';
 END IF;
 IF (OLD.repair_id,OLD.recovery_operation_id,OLD.sequence,OLD.issuer_id,OLD.prior_execution_sha256,OLD.prior_repair_id,OLD.command_sha256,OLD.command)
  IS DISTINCT FROM (NEW.repair_id,NEW.recovery_operation_id,NEW.sequence,NEW.issuer_id,NEW.prior_execution_sha256,NEW.prior_repair_id,NEW.command_sha256,NEW.command) THEN
  RAISE EXCEPTION 'ordinary recovery repair authority is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.result IS NOT NULL AND NEW.result IS DISTINCT FROM OLD.result THEN
  RAISE EXCEPTION 'ordinary recovery repair result is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ordinary_repair_authority_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_recovery_repairs FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_recovery_repair();
CREATE TRIGGER ordinary_repair_grant_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_repair_grants FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_recovery_repair();
