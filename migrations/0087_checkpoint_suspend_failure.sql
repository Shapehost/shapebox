-- Typed failure of a checkpoint suspend after its durable intent (register
-- CKP-105 follow-up, slice S1 of docs/design/checkpoint-post-pause-recovery.md,
-- migration part 1). A node reports the helper's hostruntime.FailureCause of
-- a suspend that failed at a step after its intent (the stage) or was refused
-- because an intent is already retained (class intent_retained). Such a
-- suspend can never succeed by retrying: the helper keeps the intent and
-- refuses every retry.
--
-- The report is recorded once per checkpoint. An identical report is a replay;
-- a different one is refused, and the trigger below keeps the recorded one
-- immutable for any writer. Recording it changes no state, operation, hold or
-- reservation: the checkpoint stays 'suspending' and fail-closed, as before.
-- Later slices (S2-S5) add the states that settle it.
--
-- No existing column, constraint, index or trigger changes.
ALTER TABLE machine_checkpoints
 ADD COLUMN suspend_failure jsonb CHECK(suspend_failure IS NULL OR (jsonb_typeof(suspend_failure)='object' AND octet_length(suspend_failure::text)<=65536)),
 ADD COLUMN suspend_failure_recorded_at timestamptz,
 ADD CONSTRAINT machine_checkpoint_suspend_failure_pair CHECK((suspend_failure IS NULL)=(suspend_failure_recorded_at IS NULL)),
 ADD CONSTRAINT machine_checkpoint_suspend_failure_command CHECK(suspend_failure IS NULL OR suspend_command IS NOT NULL);

CREATE FUNCTION preserve_checkpoint_suspend_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.suspend_failure IS NOT NULL AND (NEW.suspend_failure IS DISTINCT FROM OLD.suspend_failure OR NEW.suspend_failure_recorded_at IS DISTINCT FROM OLD.suspend_failure_recorded_at) THEN
  RAISE EXCEPTION 'checkpoint suspend failure is recorded once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_suspend_failure_once BEFORE UPDATE ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_suspend_failure();
