-- Preserve distinct failed imports across delayed delivery (SNP-56).
-- Only the most recent attempt ID survives in the pre-0112 aggregate.
CREATE TABLE publication_restore_attempts (
 operation_id text NOT NULL REFERENCES publication_restore_failures(operation_id),
 attempt_id text NOT NULL CHECK(attempt_id ~ '^[0-9a-f]{32}$'),
 class text NOT NULL CHECK(class IN ('integrity_mismatch','store_missing','store_unreadable','backend_unavailable','authority','helper','control_plane','abort','journal','timeout','canceled','internal')),
 PRIMARY KEY(operation_id,attempt_id)
);

INSERT INTO publication_restore_attempts(operation_id,attempt_id,class)
 SELECT operation_id,last_attempt_id,last_class FROM publication_restore_failures;

CREATE FUNCTION refuse_publication_restore_attempt_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'publication restore attempt history is immutable' USING ERRCODE='23514';
END $$;
CREATE TRIGGER publication_restore_attempts_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON publication_restore_attempts
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_publication_restore_attempt_change();
