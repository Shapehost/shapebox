-- R4 residue disposal of a checkpoint suspend that failed after its durable
-- intent and whose source owner is lost (register CKP-105 follow-up, slice S5b
-- of docs/design/checkpoint-post-pause-recovery.md §3.4, §5 and §8 Q6).
--
-- The platform operator alone admits the disposal of a held owner_lost
-- observation (0091). The admission is one row of
-- checkpoint_suspend_residue_disposals: the issuer, the helper command (which
-- embeds the observation) and, once the node delivers the helper's receipt,
-- that receipt. The completion moves the checkpoint to the new terminal state
-- suspend_disposed, which stays in machine_checkpoint_active: the machine
-- (observed recovery_required) keeps every hold and leaves service by delete
-- only, and the delete's completion releases the checkpoint reservation.
-- Nothing is released here.
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning','resume_recovering','suspend_recovery_required','suspend_disposed'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','resume_recovering','suspend_recovery_required','suspend_disposed');
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoint_suspend_disposed CHECK(state<>'suspend_disposed' OR (suspend_observation->>'class'='owner_lost' AND suspend_receipt IS NULL));

CREATE TABLE checkpoint_suspend_residue_disposals (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 checkpoint_id text NOT NULL UNIQUE REFERENCES machine_checkpoints(id),
 machine_id text NOT NULL REFERENCES machines(id),
 project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=131072),
 receipt jsonb CHECK(receipt IS NULL OR (jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=131072)),
 receipt_sha256 text CHECK(receipt_sha256 IS NULL OR receipt_sha256 ~ '^[0-9a-f]{64}$'),
 admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 completed_at timestamptz,
 CHECK((receipt IS NULL)=(receipt_sha256 IS NULL) AND (receipt IS NULL)=(completed_at IS NULL)),
 CHECK(command->>'operation_id'=operation_id AND command->'observation'->>'class'='owner_lost' AND command->'observation'->'probe'->'suspend'->>'checkpoint_id'=checkpoint_id),
 CHECK(receipt IS NULL OR (receipt->>'command_sha256'=command_sha256 AND receipt->'command'=command))
);
CREATE INDEX checkpoint_suspend_residue_disposals_node ON checkpoint_suspend_residue_disposals(node_id) WHERE receipt IS NULL;

-- The admission and its receipt are retained authority: no DELETE, nothing
-- but the receipt (once) ever changes.
CREATE FUNCTION preserve_checkpoint_suspend_residue_disposal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint suspend residue disposal authority is retained' USING ERRCODE='23514';
 END IF;
 IF NEW.operation_id IS DISTINCT FROM OLD.operation_id
 OR NEW.checkpoint_id IS DISTINCT FROM OLD.checkpoint_id
 OR NEW.machine_id IS DISTINCT FROM OLD.machine_id
 OR NEW.project_id IS DISTINCT FROM OLD.project_id
 OR NEW.node_id IS DISTINCT FROM OLD.node_id
 OR NEW.issuer_id IS DISTINCT FROM OLD.issuer_id
 OR NEW.command_sha256 IS DISTINCT FROM OLD.command_sha256
 OR NEW.command IS DISTINCT FROM OLD.command
 OR NEW.admitted_at IS DISTINCT FROM OLD.admitted_at
 OR (OLD.receipt IS NOT NULL AND (NEW.receipt IS DISTINCT FROM OLD.receipt OR NEW.receipt_sha256 IS DISTINCT FROM OLD.receipt_sha256 OR NEW.completed_at IS DISTINCT FROM OLD.completed_at)) THEN
  RAISE EXCEPTION 'immutable checkpoint suspend residue disposal' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_suspend_residue_disposal_guard BEFORE UPDATE OR DELETE ON checkpoint_suspend_residue_disposals FOR EACH ROW EXECUTE FUNCTION preserve_checkpoint_suspend_residue_disposal();
CREATE TRIGGER checkpoint_suspend_residue_disposal_truncate BEFORE TRUNCATE ON checkpoint_suspend_residue_disposals FOR EACH STATEMENT EXECUTE FUNCTION refuse_retained_history_truncate();

-- A checkpoint enters suspend_disposed only with its completed disposal, from
-- suspend_recovery_required, and never leaves it.
CREATE FUNCTION guard_checkpoint_suspend_disposed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.state='suspend_disposed' AND NEW.state<>'suspend_disposed' THEN
  RAISE EXCEPTION 'a disposed suspend is terminal' USING ERRCODE='23514';
 END IF;
 IF NEW.state='suspend_disposed' AND OLD.state<>'suspend_disposed' AND (OLD.state<>'suspend_recovery_required' OR NOT EXISTS(SELECT 1 FROM checkpoint_suspend_residue_disposals d WHERE d.checkpoint_id=NEW.id AND d.receipt IS NOT NULL)) THEN
  RAISE EXCEPTION 'a suspend is disposed only by its completed residue disposal' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_suspend_disposed_guard BEFORE UPDATE OF state ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION guard_checkpoint_suspend_disposed();
