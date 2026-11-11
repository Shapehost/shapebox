ALTER TABLE machines DROP CONSTRAINT machines_generation_check;
ALTER TABLE machines ADD CONSTRAINT machines_generation_check CHECK(generation>=1);
ALTER TABLE machines ADD COLUMN current_operation_id text;
UPDATE machines SET current_operation_id=operation_id;
ALTER TABLE machines ALTER COLUMN current_operation_id SET NOT NULL;
CREATE TABLE machine_incarnations (
 operation_id text PRIMARY KEY REFERENCES operations(id), machine_id text NOT NULL REFERENCES machines(id), node_id text NOT NULL REFERENCES nodes(id), assignment_id text NOT NULL UNIQUE, generation bigint NOT NULL CHECK(generation>=1), assignment_epoch bigint NOT NULL CHECK(assignment_epoch=1), node_generation_sha256 text NOT NULL, previous_operation_id text REFERENCES machine_incarnations(operation_id), admission_result jsonb,
 UNIQUE(machine_id,generation), UNIQUE(machine_id,node_id,operation_id), UNIQUE(machine_id,node_id,operation_id,assignment_id)
);
INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines;
ALTER TABLE machines ADD FOREIGN KEY(id,node_id,current_operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id) DEFERRABLE INITIALLY DEFERRED;
DO $$ DECLARE r record; BEGIN
 FOR r IN SELECT conrelid::regclass AS tab,conname FROM pg_constraint WHERE contype='f' AND confrelid='machines'::regclass AND conrelid IN ('machine_command_receipts'::regclass,'machine_runtime_observations'::regclass,'machine_stops'::regclass,'machine_deletions'::regclass) LOOP
 EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',r.tab,r.conname);
 END LOOP;
END $$;
ALTER TABLE machine_command_receipts DROP CONSTRAINT machine_command_receipts_machine_id_key;
ALTER TABLE machine_command_receipts ADD FOREIGN KEY(machine_id,node_id,operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id);
ALTER TABLE machine_runtime_observations ADD FOREIGN KEY(machine_id,node_id,operation_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id);
ALTER TABLE machine_stops DROP CONSTRAINT machine_stops_pkey;
ALTER TABLE machine_stops ADD PRIMARY KEY(operation_id);
ALTER TABLE machine_stops ADD FOREIGN KEY(machine_id,node_id,create_operation_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id);
ALTER TABLE machine_deletions ADD FOREIGN KEY(machine_id,node_id,create_operation_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id);
ALTER TABLE machine_reservations ADD COLUMN compute_released_at timestamptz;
UPDATE machine_reservations r SET compute_released_at=COALESCE(r.released_at,s.completed_at) FROM machine_stops s WHERE s.machine_id=r.machine_id AND s.completed_at IS NOT NULL;
UPDATE machine_reservations SET compute_released_at=released_at WHERE released_at IS NOT NULL;
DROP VIEW machine_runtime_inventory;
CREATE VIEW machine_runtime_inventory AS SELECT m.*, CASE WHEN m.observed_state IN ('stopped','deleted') THEN true WHEN m.observed_state='running' THEN COALESCE(m.observed_at>clock_timestamp()-interval '2 minutes' AND n.last_heartbeat_at>clock_timestamp()-interval '2 minutes' AND n.reported_generation=m.node_generation_sha256 AND n.revoked_at IS NULL AND n.state<>'Revoked' AND n.cert_not_after>clock_timestamp(),false) ELSE false END AS runtime_current FROM machines m JOIN nodes n ON n.id=m.node_id;
