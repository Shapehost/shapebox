-- A direct delete has one retained inspection. Expiry closes the reply
-- window without clearing the hold. No row grants disposal authority.
CREATE TABLE checkpoint_cleanup_inspections (
 checkpoint_id text PRIMARY KEY REFERENCES machine_checkpoints(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 challenge text NOT NULL UNIQUE CHECK(challenge ~ '^[0-9a-f]{32}$'),
 inspection_sha256 text NOT NULL CHECK(inspection_sha256 ~ '^[0-9a-f]{64}$'),
 issued_at timestamptz NOT NULL CHECK(isfinite(issued_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 diagnosis jsonb,
 recorded_at timestamptz,
 CHECK(expires_at > issued_at AND expires_at <= issued_at + interval '30 seconds'),
 CHECK((diagnosis IS NULL) = (recorded_at IS NULL)),
 CHECK(recorded_at >= issued_at AND recorded_at < expires_at),
 CHECK(diagnosis IS NULL OR (
    octet_length(diagnosis::text) <= 131072
    AND diagnosis->'version' = '1'::jsonb
    AND diagnosis->>'trigger' = 'cleanup'
    AND diagnosis->>'checkpoint_id' = checkpoint_id
    AND (diagnosis->>'observed_at')::timestamptz BETWEEN issued_at AND recorded_at
 ) IS TRUE)
);

CREATE FUNCTION guard_checkpoint_cleanup_inspection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.diagnosis IS NULL AND NEW.issued_at <= clock_timestamp() THEN
   RETURN NEW;
  END IF;
 ELSIF TG_OP='UPDATE' THEN
  IF OLD.diagnosis IS NULL AND NEW.diagnosis IS NOT NULL AND NEW.recorded_at <= clock_timestamp()
     AND clock_timestamp() < OLD.expires_at
     AND (to_jsonb(NEW)-ARRAY['diagnosis','recorded_at'])=(to_jsonb(OLD)-ARRAY['diagnosis','recorded_at']) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'checkpoint cleanup inspection allows one diagnosis only' USING ERRCODE='23514';
END $$;
CREATE TRIGGER checkpoint_cleanup_inspection_immutable BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_cleanup_inspections FOR EACH ROW EXECUTE FUNCTION guard_checkpoint_cleanup_inspection();
CREATE TRIGGER checkpoint_cleanup_inspection_truncate BEFORE TRUNCATE ON checkpoint_cleanup_inspections FOR EACH STATEMENT EXECUTE FUNCTION refuse_retained_history_truncate();
CREATE TRIGGER reboot_fence_checkpoint_cleanup_inspections BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_cleanup_inspections FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
