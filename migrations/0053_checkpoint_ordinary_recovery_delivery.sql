-- Recovery terminal proof preserves source ownership and all reservations.
ALTER TABLE checkpoint_ordinary_resume_recoveries
 ADD COLUMN preparation_request jsonb CHECK(preparation_request IS NULL OR (jsonb_typeof(preparation_request)='object' AND octet_length(preparation_request::text)<=131072)),
 ADD COLUMN result jsonb CHECK(result IS NULL OR (jsonb_typeof(result)='object' AND octet_length(result::text)<=131072));
CREATE TABLE checkpoint_ordinary_recovery_grants (
 operation_id text NOT NULL REFERENCES checkpoint_ordinary_resume_recoveries(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 16),
 execution_sha256 text NOT NULL CHECK(execution_sha256 ~ '^[0-9a-f]{64}$'),
 request jsonb NOT NULL CHECK(jsonb_typeof(request)='object'),
 execution jsonb NOT NULL CHECK(jsonb_typeof(execution)='object'),
 grant_body jsonb NOT NULL CHECK(jsonb_typeof(grant_body)='object'),
 PRIMARY KEY(operation_id,sequence)
);
CREATE FUNCTION preserve_ordinary_recovery_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='checkpoint_ordinary_recovery_grants' THEN
  RAISE EXCEPTION 'ordinary recovery grants are immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.result IS NOT NULL AND NEW.result IS DISTINCT FROM OLD.result THEN
  RAISE EXCEPTION 'ordinary recovery terminal result is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ordinary_recovery_grants_history BEFORE UPDATE OR DELETE ON checkpoint_ordinary_recovery_grants FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_recovery_delivery();
CREATE TRIGGER ordinary_recovery_terminal_history BEFORE UPDATE ON checkpoint_ordinary_resume_recoveries FOR EACH ROW EXECUTE FUNCTION preserve_ordinary_recovery_delivery();
