-- Control-plane abort of a checkpoint suspend that failed after its durable
-- intent (register CKP-105 follow-up, slice S4 of
-- docs/design/checkpoint-post-pause-recovery.md, migration part 3).
-- It was proposed as 0093 and 0094; #988 and #989 (S5b) took those numbers.
-- The state CHECK and machine_checkpoint_active below keep 0094's
-- suspend_disposed.
--
-- A project writer admits the abort of a 'suspending' checkpoint whose last
-- recorded observation (0091) is abortable (running_unpublished or
-- paused_unpublished). Admission writes a new operation and the abort command,
-- which embeds that observation, and moves the checkpoint to
-- suspend_aborting (still in machine_checkpoint_active: every hold stays).
-- The helper's receipt moves it to the terminal suspend_aborted, which leaves
-- machine_checkpoint_active, so the machine may take a new checkpoint; the
-- checkpoint reservation is released in that transaction and nowhere else.
-- A typed helper refusal (owner lost, publication traced, observation stale)
-- instead moves it to the held suspend_recovery_required, with every hold
-- kept.
--
-- The command, receipt and refusal are written once and never change or
-- clear; the abort command always embeds the recorded observation.
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning','resume_recovering','suspend_recovery_required','suspend_disposed','suspend_aborting','suspend_aborted'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','resume_recovering','suspend_recovery_required','suspend_disposed','suspend_aborting');

ALTER TABLE machine_checkpoints
 ADD COLUMN suspend_abort_operation_id text UNIQUE REFERENCES operations(id),
 ADD COLUMN suspend_abort_command jsonb CHECK(suspend_abort_command IS NULL OR (jsonb_typeof(suspend_abort_command)='object' AND octet_length(suspend_abort_command::text)<=65536)),
 ADD COLUMN suspend_abort_receipt jsonb CHECK(suspend_abort_receipt IS NULL OR (jsonb_typeof(suspend_abort_receipt)='object' AND octet_length(suspend_abort_receipt::text)<=65536)),
 ADD COLUMN suspend_abort_refusal text CHECK(suspend_abort_refusal IS NULL OR suspend_abort_refusal IN ('observation_stale','publication_traced','owner_lost')),
 ADD COLUMN suspend_abort_refused_at timestamptz,
 ADD CONSTRAINT machine_checkpoint_suspend_abort_pair CHECK((suspend_abort_operation_id IS NULL)=(suspend_abort_command IS NULL)),
 ADD CONSTRAINT machine_checkpoint_suspend_abort_observation CHECK(suspend_abort_command IS NULL OR (suspend_abort_command->'observation'=suspend_observation AND suspend_abort_command->>'operation_id'=suspend_abort_operation_id AND suspend_failure IS NOT NULL AND suspend_receipt IS NULL)),
 ADD CONSTRAINT machine_checkpoint_suspend_abort_outcome CHECK((suspend_abort_receipt IS NULL AND suspend_abort_refusal IS NULL) OR (suspend_abort_command IS NOT NULL AND (suspend_abort_receipt IS NULL OR suspend_abort_refusal IS NULL))),
 ADD CONSTRAINT machine_checkpoint_suspend_abort_refused_at CHECK((suspend_abort_refusal IS NULL)=(suspend_abort_refused_at IS NULL)),
 ADD CONSTRAINT machine_checkpoint_suspend_aborting CHECK(state<>'suspend_aborting' OR (suspend_abort_command IS NOT NULL AND suspend_abort_receipt IS NULL AND suspend_abort_refusal IS NULL)),
 ADD CONSTRAINT machine_checkpoint_suspend_aborted CHECK(state<>'suspend_aborted' OR suspend_abort_receipt IS NOT NULL),
 ADD CONSTRAINT machine_checkpoint_suspend_abort_state CHECK(suspend_abort_command IS NULL OR state IN ('suspend_aborting','suspend_aborted') OR (state='suspend_recovery_required' AND suspend_abort_refusal IS NOT NULL));

-- 0091 held suspend_recovery_required only for a held observation. A refused
-- abort holds it too: its observation stays the abortable one it was admitted
-- on, and the refusal names why the helper would not abort.
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoint_suspend_recovery_required;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoint_suspend_recovery_required CHECK(state<>'suspend_recovery_required' OR (suspend_observation IS NOT NULL AND suspend_receipt IS NULL AND (suspend_observation->>'class' IN ('publication_traced','source_exited','owner_lost','unclassifiable') OR suspend_abort_refusal IS NOT NULL)));

-- The abort operation, command, receipt and refusal are written once. No
-- writer changes or clears them, and a settled abort never leaves its state.
CREATE FUNCTION preserve_checkpoint_suspend_abort() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.suspend_abort_command IS NOT NULL AND (NEW.suspend_abort_command IS DISTINCT FROM OLD.suspend_abort_command OR NEW.suspend_abort_operation_id IS DISTINCT FROM OLD.suspend_abort_operation_id) THEN
  RAISE EXCEPTION 'checkpoint suspend abort command is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_abort_receipt IS NOT NULL AND NEW.suspend_abort_receipt IS DISTINCT FROM OLD.suspend_abort_receipt THEN
  RAISE EXCEPTION 'checkpoint suspend abort receipt is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_abort_refusal IS NOT NULL AND (NEW.suspend_abort_refusal IS DISTINCT FROM OLD.suspend_abort_refusal OR NEW.suspend_abort_refused_at IS DISTINCT FROM OLD.suspend_abort_refused_at) THEN
  RAISE EXCEPTION 'checkpoint suspend abort refusal is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.state='suspend_aborted' AND NEW.state<>'suspend_aborted' THEN
  RAISE EXCEPTION 'checkpoint suspend abort is settled' USING ERRCODE='23514';
 END IF;
 IF OLD.suspend_abort_command IS NULL AND NEW.suspend_abort_command IS NOT NULL AND (OLD.state<>'suspending' OR NEW.state<>'suspend_aborting') THEN
  RAISE EXCEPTION 'checkpoint suspend abort is admitted only from suspending' USING ERRCODE='23514';
 END IF;
 IF OLD.state='suspend_aborting' AND NEW.state NOT IN ('suspend_aborting','suspend_aborted','suspend_recovery_required') THEN
  RAISE EXCEPTION 'checkpoint suspend abort leaves only by its receipt or refusal' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_suspend_abort_guard BEFORE UPDATE ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_suspend_abort();

-- A deleted owner has no checkpoint history (0086, decision B), except a
-- settled suspend abort whose checkpoint reservation is released: it
-- published nothing and holds nothing (the host inventory, S5a, admits its
-- settled records beside a completed delete). The deleted-owner collection
-- trigger of 0086 is replaced with that one exception; everything else is
-- unchanged.
CREATE OR REPLACE FUNCTION require_deleted_reboot_collection() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.deletion_operation_id IS NOT NULL AND NOT (
  EXISTS(SELECT 1 FROM machine_deletions d JOIN machines m ON m.id=d.machine_id WHERE d.operation_id=NEW.deletion_operation_id AND d.machine_id=NEW.machine_id AND d.node_id=NEW.node_id AND d.completed_at IS NOT NULL AND m.project_id=NEW.project_id AND m.desired_state='deleted' AND m.observed_state='deleted')
  AND EXISTS(SELECT 1 FROM machine_reservations r WHERE r.machine_id=NEW.machine_id AND r.node_id=NEW.node_id AND r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL AND r.reboot_storage_release_receipt IS NULL)
  AND NOT EXISTS(SELECT 1 FROM machine_reboot_retirements t WHERE t.machine_id=NEW.machine_id)
  AND NOT EXISTS(SELECT 1 FROM machine_checkpoints c WHERE c.machine_id=NEW.machine_id AND (c.state<>'suspend_aborted' OR EXISTS(SELECT 1 FROM machine_checkpoint_reservations h WHERE h.checkpoint_id=c.id AND h.released_at IS NULL)))) THEN
  RAISE EXCEPTION 'deleted-owner reboot collection requires a completed deletion of a released, never fenced machine without checkpoint history' USING ERRCODE='23514',CONSTRAINT='reboot_deleted_collection_authority';
 END IF;
 RETURN NEW;
END $$;
