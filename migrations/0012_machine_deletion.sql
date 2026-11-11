ALTER TABLE machines DROP CONSTRAINT machines_desired_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state IN ('running','deleted'));
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted'));
CREATE TABLE machine_deletions (
 machine_id text PRIMARY KEY REFERENCES machines(id), operation_id text NOT NULL UNIQUE REFERENCES operations(id), create_operation_id text NOT NULL UNIQUE REFERENCES operations(id), node_id text NOT NULL REFERENCES nodes(id), command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'), requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz, receipt_sha256 bytea CHECK(receipt_sha256 IS NULL OR octet_length(receipt_sha256)=32), runtime_receipt jsonb, completion jsonb,
 FOREIGN KEY(machine_id,node_id,create_operation_id) REFERENCES machines(id,node_id,operation_id),
 CHECK ((completed_at IS NULL)=(runtime_receipt IS NULL)), CHECK ((completed_at IS NULL)=(receipt_sha256 IS NULL)), CHECK ((completed_at IS NULL)=(completion IS NULL))
);
CREATE OR REPLACE VIEW machine_runtime_inventory AS SELECT m.*,
 CASE WHEN m.observed_state IN ('stopped','deleted') THEN true WHEN m.observed_state='running' THEN COALESCE(m.observed_at>clock_timestamp()-interval '2 minutes' AND n.last_heartbeat_at>clock_timestamp()-interval '2 minutes' AND n.reported_generation=m.node_generation_sha256 AND n.revoked_at IS NULL AND n.state<>'Revoked' AND n.cert_not_after>clock_timestamp(),false) ELSE false END AS runtime_current
 FROM machines m JOIN nodes n ON n.id=m.node_id;
