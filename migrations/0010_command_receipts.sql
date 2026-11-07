ALTER TABLE machines ADD CONSTRAINT machines_id_node_key UNIQUE(id,node_id,operation_id,assignment_id);
CREATE TABLE machine_command_receipts (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 assignment_id text NOT NULL UNIQUE REFERENCES machines(assignment_id),
 node_id text NOT NULL REFERENCES nodes(id),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(machine_id,node_id,operation_id,assignment_id) REFERENCES machines(id,node_id,operation_id,assignment_id)
);
