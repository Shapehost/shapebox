-- Local immutable disk pairs have independent charges and outlive source deletion.
CREATE TABLE disk_snapshots (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), source_machine_id text NOT NULL REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id), template_id text NOT NULL REFERENCES machine_templates(id),
 create_operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 state text NOT NULL CHECK(state IN ('capturing','ready','deleting','deleted')),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object'),
 manifest jsonb, manifest_sha256 text CHECK(manifest_sha256 IS NULL OR manifest_sha256 ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), ready_at timestamptz, deleted_at timestamptz,
 UNIQUE(id,node_id,project_id), UNIQUE(id,node_id),
 CHECK((manifest IS NULL)=(manifest_sha256 IS NULL)),
 CHECK(state='capturing' OR manifest IS NOT NULL), CHECK((state='deleted')=(deleted_at IS NOT NULL))
);
CREATE INDEX disk_snapshots_source_capture ON disk_snapshots(source_machine_id) WHERE state='capturing';
CREATE TABLE snapshot_reservations (
 snapshot_id text PRIMARY KEY REFERENCES disk_snapshots(id), project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id), disk_mib bigint NOT NULL CHECK(disk_mib>0 AND disk_mib<=1099511627776),
 released_at timestamptz,
 FOREIGN KEY(snapshot_id,node_id,project_id) REFERENCES disk_snapshots(id,node_id,project_id)
);
CREATE INDEX snapshot_reservations_project ON snapshot_reservations(project_id) WHERE released_at IS NULL;
CREATE INDEX snapshot_reservations_node ON snapshot_reservations(node_id) WHERE released_at IS NULL;
CREATE TABLE snapshot_operations (
 operation_id text PRIMARY KEY REFERENCES operations(id), snapshot_id text NOT NULL REFERENCES disk_snapshots(id),
 node_id text NOT NULL REFERENCES nodes(id), action text NOT NULL CHECK(action IN ('create','delete')),
 command jsonb NOT NULL, command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), completed_at timestamptz,
 result jsonb, result_sha256 bytea CHECK(result_sha256 IS NULL OR octet_length(result_sha256)=32), completion jsonb,
 FOREIGN KEY(snapshot_id,node_id) REFERENCES disk_snapshots(id,node_id),
 UNIQUE(snapshot_id,action), CHECK((completed_at IS NULL)=(result IS NULL)),
 CHECK((completed_at IS NULL)=(result_sha256 IS NULL)), CHECK((completed_at IS NULL)=(completion IS NULL))
);
CREATE INDEX snapshot_operations_pending ON snapshot_operations(node_id,requested_at) WHERE completed_at IS NULL;
CREATE TABLE snapshot_restore_references (
 operation_id text PRIMARY KEY REFERENCES operations(id), snapshot_id text NOT NULL REFERENCES disk_snapshots(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id), released_at timestamptz
);
