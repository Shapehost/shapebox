-- Typed storage collection of a reboot-retired machine. Collection authority
-- is immutable project-scoped intent bound to the completed retirement receipt;
-- only the authenticated helper deletion receipt may be recorded, exactly once.
-- The reboot fence and machine row are unchanged: a collected machine stays
-- fenced. No hold is released by admission, repair or grant issuance.
CREATE TABLE machine_reboot_collections (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 retirement_operation_id text NOT NULL UNIQUE REFERENCES machine_reboot_retirements(operation_id),
 registration_id text NOT NULL REFERENCES node_recovery_registrations(id),
 node_id text NOT NULL REFERENCES nodes(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 project_id text NOT NULL REFERENCES projects(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=1048576),
 result_sha256 text CHECK(result_sha256 IS NULL OR result_sha256 ~ '^[0-9a-f]{64}$'),
 result jsonb CHECK(result IS NULL OR (jsonb_typeof(result)='object' AND octet_length(result::text)<=16777216)),
 completed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(project_id,request_key),
 CHECK((result IS NULL)=(completed_at IS NULL)),
 CHECK((result IS NULL)=(result_sha256 IS NULL))
);
-- Explicit administrator repair generations reopen only an authorization
-- window for the same immutable command. Skipped generations are refused.
CREATE TABLE machine_reboot_collection_repairs (
 operation_id text NOT NULL REFERENCES machine_reboot_collections(operation_id),
 generation integer NOT NULL CHECK(generation BETWEEN 1 AND 16),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 repair_sha256 text NOT NULL CHECK(repair_sha256 ~ '^[0-9a-f]{64}$'),
 repair jsonb NOT NULL CHECK(jsonb_typeof(repair)='object' AND octet_length(repair::text)<=4096),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(operation_id,generation)
);
-- Every issued helper grant is retained as evidence of what was authorized.
CREATE TABLE machine_reboot_collection_grants (
 operation_id text NOT NULL REFERENCES machine_reboot_collections(operation_id),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 1024),
 generation integer NOT NULL CHECK(generation BETWEEN 0 AND 16),
 authority_sha256 text NOT NULL CHECK(authority_sha256 ~ '^[0-9a-f]{64}$'),
 current_generation_sha256 text NOT NULL CHECK(current_generation_sha256 ~ '^[0-9a-f]{64}$'),
 grant_body jsonb NOT NULL CHECK(jsonb_typeof(grant_body)='object' AND octet_length(grant_body::text)<=4096),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(operation_id,sequence)
);
-- Resume copies released by a typed reboot collection. Kept apart from
-- checkpoint_resume_copy_releases so the release does not depend on that
-- table's own (fence-guarded) lifecycle; accounting excludes both.
CREATE TABLE machine_reboot_collection_copy_releases (
 resume_operation_id text PRIMARY KEY REFERENCES checkpoint_resume_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 collection_operation_id text NOT NULL REFERENCES machine_reboot_collections(operation_id),
 copy_disk_mib bigint NOT NULL CHECK(copy_disk_mib>0 AND copy_disk_mib<=1099511627776),
 receipt jsonb NOT NULL CHECK(jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=4096),
 completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION preserve_machine_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'reboot collection history is retained' USING ERRCODE='23514';
 END IF;
 IF TG_TABLE_NAME='machine_reboot_collections'
  AND (to_jsonb(NEW)-ARRAY['result','result_sha256','completed_at'])=(to_jsonb(OLD)-ARRAY['result','result_sha256','completed_at'])
  AND OLD.result IS NULL THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'reboot collection authority is immutable' USING ERRCODE='23514';
END $$;
CREATE TRIGGER reboot_collection_history BEFORE UPDATE OR DELETE ON machine_reboot_collections FOR EACH ROW EXECUTE FUNCTION preserve_machine_reboot_collection();
CREATE TRIGGER reboot_collection_repair_history BEFORE UPDATE OR DELETE ON machine_reboot_collection_repairs FOR EACH ROW EXECUTE FUNCTION preserve_machine_reboot_collection();
CREATE TRIGGER reboot_collection_grant_history BEFORE UPDATE OR DELETE ON machine_reboot_collection_grants FOR EACH ROW EXECUTE FUNCTION preserve_machine_reboot_collection();
CREATE TRIGGER reboot_collection_copy_release_history BEFORE UPDATE OR DELETE ON machine_reboot_collection_copy_releases FOR EACH ROW EXECUTE FUNCTION preserve_machine_reboot_collection();

-- The storage receipt is recorded only together with the disk and logical
-- release, only after compute was released, and never rewritten.
ALTER TABLE machine_reservations ADD COLUMN reboot_storage_release_receipt jsonb;
ALTER TABLE machine_reservations ADD CONSTRAINT machine_reservations_reboot_storage_release CHECK(reboot_storage_release_receipt IS NULL OR (released_at IS NOT NULL AND disk_released_at IS NOT NULL AND compute_released_at IS NOT NULL));
CREATE FUNCTION preserve_reboot_storage_release() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.reboot_storage_release_receipt IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN
  RAISE EXCEPTION 'reboot storage release is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.reboot_storage_release_receipt IS NOT NULL AND OLD.reboot_storage_release_receipt IS NULL
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_collections c WHERE c.machine_id=NEW.machine_id AND c.result IS NULL) THEN
  RAISE EXCEPTION 'reboot storage release requires a pending typed collection' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_storage_release_history BEFORE UPDATE ON machine_reservations FOR EACH ROW EXECUTE FUNCTION preserve_reboot_storage_release();
