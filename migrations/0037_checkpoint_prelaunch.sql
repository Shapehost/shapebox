-- Refusal is not a source-exit or abort receipt. All holds remain until a fence.
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused'));
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted'));
ALTER TABLE machine_checkpoints ADD COLUMN refusal_probe jsonb;
ALTER TABLE machine_checkpoints ADD COLUMN refusal_observation jsonb;
ALTER TABLE machine_checkpoints ADD COLUMN abort_operation_id text UNIQUE REFERENCES operations(id);
ALTER TABLE machine_checkpoints ADD COLUMN abort_command jsonb;
ALTER TABLE machine_checkpoints ADD COLUMN abort_receipt jsonb;
ALTER TABLE machine_checkpoints ADD CHECK((abort_operation_id IS NULL)=(abort_command IS NULL));
ALTER TABLE machine_checkpoints ADD CHECK(abort_receipt IS NULL OR abort_command IS NOT NULL);
ALTER TABLE machine_checkpoints ADD CHECK(refusal_observation IS NULL OR refusal_probe IS NOT NULL);
ALTER TABLE machine_checkpoints ADD CHECK((refusal_probe IS NULL OR (jsonb_typeof(refusal_probe)='object' AND octet_length(refusal_probe::text)<=65536)) AND (refusal_observation IS NULL OR (jsonb_typeof(refusal_observation)='object' AND octet_length(refusal_observation::text)<=65536)) AND (abort_command IS NULL OR (jsonb_typeof(abort_command)='object' AND octet_length(abort_command::text)<=131072)) AND (abort_receipt IS NULL OR (jsonb_typeof(abort_receipt)='object' AND octet_length(abort_receipt::text)<=131072)));
