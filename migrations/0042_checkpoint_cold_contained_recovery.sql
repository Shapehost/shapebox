ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused','cold_disposed','cold_target_recovered','cold_contained_recovered'));
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN contained_recovery_operation_id text UNIQUE REFERENCES operations(id);
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN contained_recovery_command jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN contained_recovery_receipt jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((contained_recovery_operation_id IS NULL)=(contained_recovery_command IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK(contained_recovery_receipt IS NULL OR (contained_recovery_command IS NOT NULL AND receipt IS NULL AND disposal_receipt IS NULL AND launch_recovery_receipt IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((contained_recovery_command IS NULL OR (jsonb_typeof(contained_recovery_command)='object' AND octet_length(contained_recovery_command::text)<=262144)) AND (contained_recovery_receipt IS NULL OR (jsonb_typeof(contained_recovery_receipt)='object' AND octet_length(contained_recovery_receipt::text)<=262144)));
