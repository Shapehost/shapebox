-- Disposal removes only a fenced, never-launched cold target. The logical
-- machine and old source debt remain held until separate typed collection.
ALTER TABLE machine_reservations ADD COLUMN disk_released_at timestamptz;
ALTER TABLE machine_reservations ADD CHECK(disk_released_at IS NULL OR compute_released_at IS NOT NULL);
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused','cold_disposed'));
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN disposal_operation_id text UNIQUE REFERENCES operations(id);
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN disposal_command jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD COLUMN disposal_receipt jsonb;
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((disposal_operation_id IS NULL)=(disposal_command IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK(disposal_receipt IS NULL OR (disposal_command IS NOT NULL AND receipt IS NULL));
ALTER TABLE machine_checkpoint_cold_recoveries ADD CHECK((disposal_command IS NULL OR (jsonb_typeof(disposal_command)='object' AND octet_length(disposal_command::text)<=262144)) AND (disposal_receipt IS NULL OR (jsonb_typeof(disposal_receipt)='object' AND octet_length(disposal_receipt::text)<=262144)));
