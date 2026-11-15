-- Recovery observation is not a stopped receipt and releases no reservations.
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required'));
ALTER TABLE machine_checkpoints ADD COLUMN recovery_probe jsonb CHECK(recovery_probe IS NULL OR (jsonb_typeof(recovery_probe)='object' AND octet_length(recovery_probe::text)<=65536));
ALTER TABLE machine_checkpoints ADD COLUMN recovery_observation jsonb CHECK(recovery_observation IS NULL OR (recovery_probe IS NOT NULL AND jsonb_typeof(recovery_observation)='object' AND octet_length(recovery_observation::text)<=65536));
