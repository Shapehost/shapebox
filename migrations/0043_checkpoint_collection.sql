-- Historical collection retires only a consumed checkpoint, never its machine.
ALTER TABLE machine_checkpoints DROP CONSTRAINT machine_checkpoints_state_check;
ALTER TABLE machine_checkpoints ADD CONSTRAINT machine_checkpoints_state_check CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning','aborting','aborted','collecting'));
ALTER TABLE machine_checkpoints ADD COLUMN collect_operation_id text UNIQUE REFERENCES operations(id);
ALTER TABLE machine_checkpoints ADD COLUMN collect_command jsonb;
ALTER TABLE machine_checkpoints ADD COLUMN collect_receipt jsonb;
ALTER TABLE machine_checkpoints ADD CHECK((collect_operation_id IS NULL)=(collect_command IS NULL));
ALTER TABLE machine_checkpoints ADD CHECK(collect_receipt IS NULL OR collect_command IS NOT NULL);
ALTER TABLE machine_checkpoints ADD CHECK((collect_command IS NULL OR (jsonb_typeof(collect_command)='object' AND octet_length(collect_command::text)<=262144)) AND (collect_receipt IS NULL OR (jsonb_typeof(collect_receipt)='object' AND octet_length(collect_receipt::text)<=262144)));
