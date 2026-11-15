-- Cold recovery never consumes checkpoint RAM and never erases the failed attempt.
CREATE TABLE machine_checkpoint_cold_recoveries (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 checkpoint_id text NOT NULL UNIQUE REFERENCES machine_checkpoints(id),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object' AND octet_length(command::text)<=262144),
 receipt jsonb CHECK(receipt IS NULL OR (jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=262144)),
 source_disk_mib bigint NOT NULL CHECK(source_disk_mib>0 AND source_disk_mib<=1099511627776),
 source_disk_released_at timestamptz,
 source_cleanup_receipt jsonb,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((source_disk_released_at IS NULL)=(source_cleanup_receipt IS NULL)),
 CHECK(source_cleanup_receipt IS NULL OR (jsonb_typeof(source_cleanup_receipt)='object' AND octet_length(source_cleanup_receipt::text)<=1048576))
);
