-- G18: cancellation of an admitted checkpoint transition that never obtained
-- launch authority (docs/checkpoint-transition-execution.md, "Cancelling an
-- admission that was never launched"). The control plane proves absence of
-- authority from its own rows under the node row lock; this migration records
-- what admission replaced, stores the immutable cancellation, re-asserts the
-- proof in the database and refuses every later authority for the attempt.

-- The exact machine, reservation and checkpoint values an admission replaced.
-- Written once by admission; the 0051 history trigger keeps it immutable.
-- Attempts admitted before this migration have none and cannot be canceled.
ALTER TABLE checkpoint_transition_attempts ADD COLUMN admitted_from jsonb CHECK(admitted_from IS NULL OR (jsonb_typeof(admitted_from)='object' AND octet_length(admitted_from::text)<=1048576));

-- A canceled admission keeps its incarnation as history. The checkpoint's
-- ownership fixes the generation of its next transition (source generation
-- plus retired attempts plus one), so a canceled incarnation must not hold
-- that generation: uniqueness applies to incarnations that were not canceled.
ALTER TABLE machine_incarnations ADD COLUMN transition_canceled_at timestamptz;
ALTER TABLE machine_incarnations DROP CONSTRAINT machine_incarnations_machine_id_generation_key;
CREATE UNIQUE INDEX machine_incarnations_live_generation ON machine_incarnations(machine_id,generation) WHERE transition_canceled_at IS NULL;

CREATE TABLE checkpoint_transition_cancellations (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 resume_operation_id text NOT NULL UNIQUE REFERENCES checkpoint_transition_attempts(operation_id),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 acknowledgement text NOT NULL CHECK(acknowledgement='closed_unrun'),
 record jsonb NOT NULL CHECK(jsonb_typeof(record)='object' AND octet_length(record::text)<=65536),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX checkpoint_transition_cancellations_checkpoint ON checkpoint_transition_cancellations(checkpoint_id,command_sha256);
CREATE TRIGGER checkpoint_transition_cancellation_history BEFORE UPDATE OR DELETE ON checkpoint_transition_cancellations FOR EACH ROW EXECUTE FUNCTION immutable_checkpoint_execution();

-- Reboot recovery fence (0047/0062) for the new table, resolved through the
-- canceled attempt like the generic history fence.
CREATE FUNCTION reject_reboot_fenced_transition_cancellation() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE machine text; ref text;
BEGIN
 FOREACH ref IN ARRAY CASE TG_OP WHEN 'INSERT' THEN ARRAY[NEW.resume_operation_id] WHEN 'DELETE' THEN ARRAY[OLD.resume_operation_id] ELSE ARRAY[OLD.resume_operation_id,NEW.resume_operation_id] END LOOP
  machine:=reboot_fence_lineage_machine('resume_attempt',ref);
  IF machine IS NULL THEN
   RAISE EXCEPTION 'reboot fence cannot resolve the machine lineage of a transition cancellation' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
  PERFORM id FROM machines WHERE id=machine FOR SHARE;
  IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
   RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_fence_checkpoint_transition_cancellations BEFORE INSERT OR UPDATE OR DELETE ON checkpoint_transition_cancellations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_transition_cancellation();

-- The proof, in the database: the attempt row is locked (every authority
-- writer below takes it FOR SHARE first), and each check is its own statement
-- with a fresh snapshot. Grant rows of the attempt are rows keyed by the
-- resume operation or by any of its lifecycle operations (design F5).
CREATE FUNCTION assert_transition_never_authorized() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE attempt record;
BEGIN
 SELECT t.result,t.admitted_from,a.checkpoint_id,a.machine_id INTO attempt FROM checkpoint_transition_attempts t JOIN checkpoint_resume_attempts a ON a.operation_id=t.operation_id WHERE t.operation_id=NEW.resume_operation_id FOR UPDATE OF t;
 IF NOT FOUND OR attempt.result IS NOT NULL OR attempt.admitted_from IS NULL OR attempt.checkpoint_id<>NEW.checkpoint_id THEN
  RAISE EXCEPTION 'transition cancellation requires an unrun recorded admission' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_cancellation_proof';
 END IF;
 IF EXISTS(SELECT 1 FROM checkpoint_transition_execution_grants WHERE operation_id=NEW.resume_operation_id OR operation_id IN (SELECT operation_id FROM checkpoint_transition_lifecycle WHERE resume_operation_id=NEW.resume_operation_id)) THEN
  RAISE EXCEPTION 'transition launch authority was issued' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_cancellation_proof';
 END IF;
 IF EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=NEW.resume_operation_id) THEN
  RAISE EXCEPTION 'transition command was received' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_cancellation_proof';
 END IF;
 IF EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle WHERE resume_operation_id=NEW.resume_operation_id) OR EXISTS(SELECT 1 FROM checkpoint_transition_owner_observations WHERE resume_operation_id=NEW.resume_operation_id) THEN
  RAISE EXCEPTION 'transition lifecycle has started' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_cancellation_proof';
 END IF;
 -- The restore precedes the record: neither the checkpoint nor the machine
 -- may still name the canceled attempt.
 IF EXISTS(SELECT 1 FROM machine_checkpoints WHERE id=NEW.checkpoint_id AND (resume_operation_id=NEW.resume_operation_id OR state<>'resume_retryable'))
 OR EXISTS(SELECT 1 FROM machines WHERE id=attempt.machine_id AND current_operation_id=NEW.resume_operation_id) THEN
  RAISE EXCEPTION 'transition cancellation must restore the admission first' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_cancellation_proof';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_transition_cancellation_proof BEFORE INSERT ON checkpoint_transition_cancellations FOR EACH ROW EXECUTE FUNCTION assert_transition_never_authorized();

-- After a cancellation nothing may authorize, receive, prepare, complete or
-- recover the attempt. TG_ARGV[0] names the column holding the operation.
CREATE FUNCTION reject_canceled_transition_authority() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE op text;
BEGIN
 op:=to_jsonb(NEW)->>TG_ARGV[0];
 IF TG_TABLE_NAME='checkpoint_transition_execution_grants' THEN
  op:=COALESCE((SELECT resume_operation_id FROM checkpoint_transition_lifecycle WHERE operation_id=op),op);
 END IF;
 -- Serializes with a cancellation, which holds the attempt row FOR UPDATE.
 PERFORM 1 FROM checkpoint_transition_attempts WHERE operation_id=op FOR SHARE;
 IF EXISTS(SELECT 1 FROM checkpoint_transition_cancellations WHERE resume_operation_id=op) THEN
  RAISE EXCEPTION 'checkpoint transition was canceled' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_canceled';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_transition_canceled_grants BEFORE INSERT ON checkpoint_transition_execution_grants FOR EACH ROW EXECUTE FUNCTION reject_canceled_transition_authority('operation_id');
CREATE TRIGGER checkpoint_transition_canceled_receipts BEFORE INSERT ON machine_command_receipts FOR EACH ROW EXECUTE FUNCTION reject_canceled_transition_authority('operation_id');
CREATE TRIGGER checkpoint_transition_canceled_lifecycle BEFORE INSERT ON checkpoint_transition_lifecycle FOR EACH ROW EXECUTE FUNCTION reject_canceled_transition_authority('resume_operation_id');
CREATE TRIGGER checkpoint_transition_canceled_observations BEFORE INSERT ON checkpoint_transition_owner_observations FOR EACH ROW EXECUTE FUNCTION reject_canceled_transition_authority('resume_operation_id');
CREATE TRIGGER checkpoint_transition_canceled_attempt BEFORE UPDATE ON checkpoint_transition_attempts FOR EACH ROW WHEN (NEW.preparation_request IS DISTINCT FROM OLD.preparation_request OR NEW.result IS DISTINCT FROM OLD.result) EXECUTE FUNCTION reject_canceled_transition_authority('operation_id');

-- An incarnation is marked canceled only by its recorded cancellation, once,
-- with nothing else changed, and is never inserted canceled.
CREATE FUNCTION guard_canceled_incarnation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.transition_canceled_at IS NOT NULL THEN
   RAISE EXCEPTION 'incarnation inserted canceled' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_canceled';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.transition_canceled_at IS DISTINCT FROM OLD.transition_canceled_at THEN
  IF OLD.transition_canceled_at IS NOT NULL OR NEW.transition_canceled_at IS NULL
  OR (to_jsonb(NEW)-'transition_canceled_at')<>(to_jsonb(OLD)-'transition_canceled_at')
  OR NOT EXISTS(SELECT 1 FROM checkpoint_transition_cancellations WHERE resume_operation_id=NEW.operation_id) THEN
   RAISE EXCEPTION 'incarnation cancellation requires its recorded transition cancellation' USING ERRCODE='23514',CONSTRAINT='checkpoint_transition_canceled';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER machine_incarnation_transition_canceled BEFORE INSERT OR UPDATE ON machine_incarnations FOR EACH ROW EXECUTE FUNCTION guard_canceled_incarnation();
