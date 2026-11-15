-- Dead launched recovery is distinct from proof that no launch occurred.
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused','cold_disposed','cold_target_recovered'));
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN launch_recovery_operation_id text UNIQUE REFERENCES operations(id);
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN launch_recovery_command jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN launch_recovery_receipt jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((launch_recovery_operation_id IS NULL)=(launch_recovery_command IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK(launch_recovery_receipt IS NULL OR (launch_recovery_command IS NOT NULL AND receipt IS NULL AND disposal_receipt IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((launch_recovery_command IS NULL OR (jsonb_typeof(launch_recovery_command)='object' AND octet_length(launch_recovery_command::text)<=262144)) AND (launch_recovery_receipt IS NULL OR (jsonb_typeof(launch_recovery_receipt)='object' AND octet_length(launch_recovery_receipt::text)<=262144)));
