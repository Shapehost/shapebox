-- Damage fence and tenant states for a damaged checkpoint (register CKP-10,
-- slice S2 of docs/design/checkpoint-damaged-recovery.md §2.2, §4 and §7.1).
--
-- A project writer fences a pre-claim resume whose refusal probe got no
-- helper observation and whose latest accepted damage diagnosis (0093) found
-- damage. The helper re-runs the diagnosis under the lifecycle lock and
-- publishes a durable fence receipt; the control plane then cancels the
-- resume, releases its compute (as an abort does), keeps every disk and
-- checkpoint hold, and shows the machine checkpoint_damaged (an authentic
-- disk pair exists) or checkpoint_lost (none does), with the class-level
-- reason (owner decision Q1).
--
-- A tenant delete of a fenced checkpoint whose bytes only a platform
-- operator may remove (D4, D6, D7, or D3 with a foreign name) moves the
-- machine to awaiting_operator_disposal. From then on its checkpoint holds
-- are charged to the platform account, not the project's quota (owner
-- decision Q7): the reservation rows stay unreleased and node accounting
-- keeps counting them (§4.2), so no deletion receipt can stand for storage
-- an operator still holds. The operator disposal itself is slice S5.
--
-- A completed D4 or D7 fence is a security incident (owner decision Q5): the
-- control plane records a system audit event and puts the node into
-- maintenance (cordoned) when it was active, as a transition of source
-- checkpoint_damage by the user who requested the fence. Leaving maintenance
-- stays the administrator's capacity configuration.
ALTER TABLE node_maintenance_transitions DROP CONSTRAINT node_maintenance_transitions_source_check;
ALTER TABLE node_maintenance_transitions ADD CONSTRAINT node_maintenance_transitions_source_check CHECK(source IN ('maintenance_mode','capacity','checkpoint_damage'));

-- Fences are retained for the life of the machine row and at least one year
-- (Q4d): no DELETE or TRUNCATE; the command is immutable, the receipt and
-- the tenant delete are each written once.
-- The state CHECK and machine_checkpoint_active keep every state of 0094
-- (suspend_disposed) and 0095 (suspend_aborting, suspend_aborted) and add the
-- fence's two.
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting','resume_retiring','resume_retryable','transitioning','transition_running','transition_terminal','transition_cleaning','resume_recovering','suspend_recovery_required','suspend_disposed','suspend_aborting','suspend_aborted','damage_fencing','damage_fenced'));
DROP INDEX machine_checkpoint_active;
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming','resume_retiring','resume_retryable','transitioning','transition_terminal','resume_recovering','suspend_recovery_required','suspend_disposed','suspend_aborting','damage_fencing','damage_fenced');

ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused','cold_disposed','cold_target_recovered','cold_contained_recovered','reboot_fenced','reboot_retired','checkpoint_damaged','checkpoint_lost','awaiting_operator_disposal'));

-- The tenant event of a completed fence (§4.3). Its payload is the
-- class-level notice only: no path, inode, errno or CKP-12 text.
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_event_type_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_event_type_check CHECK ((event_type='operation.requested' AND operation_revision=0) OR (event_type IN ('operation.transitioned','machine.runtime_observed','machine.checkpoint_damaged') AND operation_revision>0));

CREATE TABLE checkpoint_damage_fences (
 checkpoint_id text PRIMARY KEY REFERENCES machine_checkpoints(id),
 machine_id text NOT NULL REFERENCES machines(id),
 project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id),
 resume_operation_id text NOT NULL UNIQUE,
 requested_by text NOT NULL REFERENCES auth_users(id),
 operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 challenge_id text NOT NULL CHECK(challenge_id ~ '^[0-9a-f]{32}$'),
 class text NOT NULL CHECK(class IN ('d1_same_inode_digest','d2_digest_mismatch','d3_missing_or_extra','d4_substituted','d5_unreadable','d6_legacy','d7_invalid_provenance')),
 reason text NOT NULL CHECK(reason IN ('artifact_damaged','artifact_missing','artifact_unreadable','legacy_checkpoint','integrity_suspect')),
 disk_data_preserved boolean NOT NULL,
 operator_disposal boolean NOT NULL,
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=196608),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 receipt jsonb CHECK(receipt IS NULL OR (jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=262144)),
 completed_at timestamptz,
 deletion_operation_id text UNIQUE REFERENCES operations(id),
 deletion_requested_at timestamptz,
 CHECK((receipt IS NULL)=(completed_at IS NULL)),
 CHECK((deletion_operation_id IS NULL)=(deletion_requested_at IS NULL)),
 CHECK(deletion_operation_id IS NULL OR (receipt IS NOT NULL AND operator_disposal)),
 CHECK(command->>'operation_id'=operation_id AND command->'observation'->'probe'->>'challenge_id'=challenge_id AND command->'observation'->'diagnosis'->>'class'=class AND command->'observation'->'diagnosis'->>'checkpoint_id'=checkpoint_id AND command->'observation'->'probe'->'resume'->'identity'->>'operation_id'=resume_operation_id)
);
CREATE INDEX checkpoint_damage_fences_machine ON checkpoint_damage_fences(machine_id);
CREATE INDEX checkpoint_damage_fences_pending ON checkpoint_damage_fences(node_id,requested_at) WHERE receipt IS NULL;
CREATE INDEX checkpoint_damage_fences_platform ON checkpoint_damage_fences(project_id) WHERE deletion_operation_id IS NOT NULL;

CREATE FUNCTION guard_checkpoint_damage_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'checkpoint damage fences are retained' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW)-ARRAY['receipt','completed_at','deletion_operation_id','deletion_requested_at'])<>(to_jsonb(OLD)-ARRAY['receipt','completed_at','deletion_operation_id','deletion_requested_at'])
  OR (OLD.receipt IS NOT NULL AND (NEW.receipt IS DISTINCT FROM OLD.receipt OR NEW.completed_at IS DISTINCT FROM OLD.completed_at))
  OR (OLD.deletion_operation_id IS NOT NULL AND (NEW.deletion_operation_id IS DISTINCT FROM OLD.deletion_operation_id OR NEW.deletion_requested_at IS DISTINCT FROM OLD.deletion_requested_at)) THEN
  RAISE EXCEPTION 'checkpoint damage fence records are immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_damage_fence_immutable BEFORE UPDATE OR DELETE ON checkpoint_damage_fences FOR EACH ROW EXECUTE FUNCTION guard_checkpoint_damage_fence();
CREATE TRIGGER checkpoint_damage_fence_truncate BEFORE TRUNCATE ON checkpoint_damage_fences FOR EACH STATEMENT EXECUTE FUNCTION refuse_retained_history_truncate();
CREATE TRIGGER reboot_fence_checkpoint_damage_fences BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_damage_fences FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
