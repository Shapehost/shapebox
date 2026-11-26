-- Typed refusal settlement of an admitted resume retirement (CKP-103).
-- A helper that durably refused one retirement command before any retirement
-- intent of the claimed attempt existed returns a refusal receipt; the control
-- plane records it here and settles the checkpoint back to resuming. Nothing
-- is released: the attempt, its copy budget and every reservation stay as
-- they were before admission, so a corrected retirement can be admitted.
--
-- A retirement row is settled by exactly one of result (completed) or
-- refusal (refused), and completed_at records either. At most one unrefused
-- retirement exists per attempt; refused rows are immutable history. Every
-- earlier row keeps its value: refusal is NULL on upgrade.
ALTER TABLE checkpoint_resume_retirements
 ADD COLUMN refusal jsonb CHECK(jsonb_typeof(refusal)='object' AND octet_length(refusal::text)<=1048576);
DO $$
DECLARE c text;
BEGIN
 SELECT conname INTO STRICT c FROM pg_constraint
  WHERE conrelid='checkpoint_resume_retirements'::regclass AND contype='c'
   AND pg_get_constraintdef(oid)='CHECK (((result IS NULL) = (completed_at IS NULL)))';
 EXECUTE format('ALTER TABLE checkpoint_resume_retirements DROP CONSTRAINT %I', c);
END $$;
ALTER TABLE checkpoint_resume_retirements
 ADD CONSTRAINT checkpoint_resume_retirements_settled CHECK((completed_at IS NULL)=(result IS NULL AND refusal IS NULL)),
 ADD CONSTRAINT checkpoint_resume_retirements_one_outcome CHECK(result IS NULL OR refusal IS NULL),
 DROP CONSTRAINT checkpoint_resume_retirements_resume_operation_id_key;
CREATE UNIQUE INDEX checkpoint_resume_retirements_unrefused ON checkpoint_resume_retirements(resume_operation_id) WHERE refusal IS NULL;
CREATE INDEX checkpoint_resume_retirements_attempt ON checkpoint_resume_retirements(resume_operation_id);

-- The attempt branch is unchanged. A retirement row may set preparation and
-- then exactly one outcome; once settled (result or refusal) it is immutable.
CREATE OR REPLACE FUNCTION preserve_checkpoint_resume_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'resume history is retained' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='checkpoint_resume_attempts' THEN
  IF (to_jsonb(NEW)-'resume_receipt')<>(to_jsonb(OLD)-'resume_receipt') OR
     (OLD.resume_receipt IS NOT NULL AND NEW.resume_receipt IS DISTINCT FROM OLD.resume_receipt)
  THEN RAISE EXCEPTION 'immutable resume attempt' USING ERRCODE='23514'; END IF;
 ELSE
  IF (to_jsonb(NEW)-ARRAY['preparation_request','result','retry_ownership','completed_at','refusal'])<>(to_jsonb(OLD)-ARRAY['preparation_request','result','retry_ownership','completed_at','refusal']) OR
     ((OLD.result IS NOT NULL OR OLD.refusal IS NOT NULL) AND NEW IS DISTINCT FROM OLD)
  THEN RAISE EXCEPTION 'immutable resume retirement' USING ERRCODE='23514'; END IF;
  -- A refused retirement never had execution authority.
  IF NEW.refusal IS NOT NULL AND EXISTS(SELECT 1 FROM checkpoint_resume_retirement_executions e WHERE e.retirement_operation_id=NEW.operation_id)
  THEN RAISE EXCEPTION 'refused resume retirement has an execution' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
