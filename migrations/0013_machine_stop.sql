ALTER TABLE machines DROP CONSTRAINT machines_desired_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state IN ('running','stopped','deleted'));
ALTER TABLE machines ADD COLUMN desired_revision bigint NOT NULL DEFAULT 0 CHECK(desired_revision>=0);
CREATE TABLE machine_stops (
 machine_id text PRIMARY KEY REFERENCES machines(id), operation_id text NOT NULL UNIQUE REFERENCES operations(id), create_operation_id text NOT NULL UNIQUE REFERENCES operations(id), node_id text NOT NULL REFERENCES nodes(id), command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'), requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz, receipt_sha256 bytea CHECK(receipt_sha256 IS NULL OR octet_length(receipt_sha256)=32), runtime_receipt jsonb, completion jsonb,
 FOREIGN KEY(machine_id,node_id,create_operation_id) REFERENCES machines(id,node_id,operation_id),
 CHECK ((completed_at IS NULL)=(runtime_receipt IS NULL)), CHECK ((completed_at IS NULL)=(receipt_sha256 IS NULL)), CHECK ((completed_at IS NULL)=(completion IS NULL))
);
