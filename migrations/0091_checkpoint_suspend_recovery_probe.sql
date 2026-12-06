-- Read-only probe of a checkpoint suspend that failed after its durable intent
-- (register CKP-105 follow-up, slice S2 of
-- docs/design/checkpoint-post-pause-recovery.md, migration part 2).
--
-- Once the node has reported the suspend's typed failure (0087), the control
-- plane may issue a probe challenge (suspend_probe) and record the helper's
-- observation (suspend_observation): the residue class computed under the
-- helper's manager lock. A class that can never be aborted back to running
-- (publication_traced, source_exited, owner_lost, unclassifiable) moves the
-- checkpoint to the new held state suspend_recovery_required, which stays in
-- machine_checkpoint_active, and the machine to observed recovery_required. A
-- held observation is immutable. An abortable one (running_unpublished,
-- paused_unpublished) leaves the checkpoint 'suspending'; a later probe may
-- replace it, until the checkpoint leaves 'suspending'.
--
-- Nothing is released: every hold and reservation stays. The suspend_aborting
-- and suspend_aborted states come with the abort (S4).
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning','resume_recovering','suspend_recovery_required'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','resume_recovering','suspend_recovery_required');

ALTER TABLE machine_checkpoints
 ADD COLUMN suspend_probe jsonb CHECK(suspend_probe IS NULL OR (jsonb_typeof(suspend_probe)='object' AND octet_length(suspend_probe::text)<=65536)),
 ADD COLUMN suspend_observation jsonb CHECK(suspend_observation IS NULL OR (jsonb_typeof(suspend_observation)='object' AND octet_length(suspend_observation::text)<=65536)),
 ADD CONSTRAINT machine_checkpoint_suspend_probe_failure CHECK(suspend_probe IS NULL OR suspend_failure IS NOT NULL),
 ADD CONSTRAINT machine_checkpoint_suspend_observation_probe CHECK(suspend_observation IS NULL OR suspend_probe IS NOT NULL),
 ADD CONSTRAINT machine_checkpoint_suspend_recovery_required CHECK(state<>'suspend_recovery_required' OR (suspend_observation IS NOT NULL AND suspend_receipt IS NULL AND suspend_observation->>'class' IN ('publication_traced','source_exited','owner_lost','unclassifiable')));

-- A held observation and its probe never change. An abortable observation
-- changes only while the checkpoint is 'suspending', and only to another
-- observation. No writer clears either column. The state itself is not pinned
-- here: the later disposal slice (S5) settles a held checkpoint.
CREATE FUNCTION preserve_checkpoint_suspend_observation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.suspend_observation IS NOT NULL AND NEW.suspend_observation IS NULL THEN
  RAISE EXCEPTION 'checkpoint suspend observation is never cleared' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_probe IS NOT NULL AND NEW.suspend_probe IS NULL THEN
  RAISE EXCEPTION 'checkpoint suspend probe is never cleared' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_observation IS NOT NULL AND OLD.suspend_observation->>'class' NOT IN ('running_unpublished','paused_unpublished') AND (NEW.suspend_observation IS DISTINCT FROM OLD.suspend_observation OR NEW.suspend_probe IS DISTINCT FROM OLD.suspend_probe) THEN
  RAISE EXCEPTION 'checkpoint suspend observation is held' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_observation IS NOT NULL AND NEW.suspend_observation IS DISTINCT FROM OLD.suspend_observation AND OLD.state<>'suspending' THEN
  RAISE EXCEPTION 'checkpoint suspend observation is recorded' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_suspend_observation_guard BEFORE UPDATE ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_suspend_observation();
