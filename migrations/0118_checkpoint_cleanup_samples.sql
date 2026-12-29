-- Keep the original held delete and every challenge. Each successor
-- references the preceding, recorded read failure on that same delete.
ALTER TABLE checkpoint_cleanup_inspections
 ADD COLUMN sample_number integer NOT NULL DEFAULT 1 CHECK (sample_number BETWEEN 1 AND 64),
 ADD COLUMN previous_challenge text,
 ADD CHECK ((sample_number=1) = (previous_challenge IS NULL)),
 DROP CONSTRAINT checkpoint_cleanup_inspections_pkey,
 DROP CONSTRAINT checkpoint_cleanup_inspections_machine_id_key,
 DROP CONSTRAINT checkpoint_cleanup_inspections_operation_id_key,
 ADD PRIMARY KEY (checkpoint_id,sample_number),
 ADD UNIQUE (machine_id,sample_number),
 ADD UNIQUE (operation_id,sample_number);

CREATE FUNCTION guard_checkpoint_cleanup_sample() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.sample_number>1 AND NOT EXISTS (
   SELECT FROM checkpoint_cleanup_inspections p
   WHERE p.checkpoint_id=NEW.checkpoint_id AND p.machine_id=NEW.machine_id
     AND p.operation_id=NEW.operation_id AND p.sample_number=NEW.sample_number-1
     AND p.challenge=NEW.previous_challenge AND p.diagnosis->>'class'='d5_unreadable'
     AND p.recorded_at + interval '10 minutes' <= NEW.issued_at
 ) THEN
  RAISE EXCEPTION 'cleanup sample requires a spaced read failure' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_cleanup_sample_chain BEFORE INSERT ON checkpoint_cleanup_inspections
 FOR EACH ROW EXECUTE FUNCTION guard_checkpoint_cleanup_sample();
