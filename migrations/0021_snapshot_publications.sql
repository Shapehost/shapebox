-- Admission only: no completion path or durability claim exists in this slice.
-- No quota rows are installed by default, so new publication is disabled.
CREATE TABLE snapshot_publication_quotas (
 project_id text PRIMARY KEY REFERENCES projects(id),
 remote_mib bigint NOT NULL DEFAULT 0 CHECK(remote_mib BETWEEN 0 AND 1099511627776),
 pending_limit bigint NOT NULL DEFAULT 0 CHECK(pending_limit BETWEEN 0 AND 64)
);
CREATE TABLE snapshot_publications (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 project_id text NOT NULL REFERENCES projects(id), snapshot_id text NOT NULL,
 node_id text NOT NULL REFERENCES nodes(id),
 backend_id text NOT NULL CHECK(backend_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 backend_config_sha256 text NOT NULL CHECK(backend_config_sha256 ~ '^[0-9a-f]{64}$'),
 backend_scope text NOT NULL CHECK(backend_scope IN ('local','independent_unqualified')),
 source_manifest_sha256 text NOT NULL CHECK(source_manifest_sha256 ~ '^[0-9a-f]{64}$'),
 source_spec jsonb NOT NULL CHECK(jsonb_typeof(source_spec)='object'),
 remote_mib bigint NOT NULL CHECK(remote_mib BETWEEN 1 AND 1048576),
 staging_mib bigint NOT NULL CHECK(staging_mib=40),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','canceled')),
 dispatch_started_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), canceled_at timestamptz,
 cancel_operation_id text UNIQUE REFERENCES operations(id),
 FOREIGN KEY(snapshot_id,node_id,project_id) REFERENCES disk_snapshots(id,node_id,project_id),
 UNIQUE(id,project_id,node_id,remote_mib,staging_mib),
 UNIQUE(id,snapshot_id,node_id,project_id),
 CHECK((state='canceled')=(canceled_at IS NOT NULL)),
 CHECK((state='canceled')=(cancel_operation_id IS NOT NULL)),
 CHECK(state<>'canceled' OR dispatch_started_at IS NULL),
 CHECK(canceled_at IS NULL OR canceled_at>=created_at)
);
CREATE INDEX snapshot_publications_pending ON snapshot_publications(node_id,created_at,id) WHERE state='pending';
CREATE TABLE snapshot_publication_reservations (
 publication_id text PRIMARY KEY, project_id text NOT NULL, node_id text NOT NULL,
 remote_mib bigint NOT NULL, staging_mib bigint NOT NULL,
 remote_released_at timestamptz, staging_released_at timestamptz,
 FOREIGN KEY(publication_id,project_id,node_id,remote_mib,staging_mib) REFERENCES snapshot_publications(id,project_id,node_id,remote_mib,staging_mib)
);
CREATE INDEX snapshot_publication_remote_usage ON snapshot_publication_reservations(project_id) WHERE remote_released_at IS NULL;
CREATE INDEX snapshot_publication_staging_usage ON snapshot_publication_reservations(node_id) WHERE staging_released_at IS NULL;
CREATE TABLE snapshot_transfer_references (
 publication_id text PRIMARY KEY, snapshot_id text NOT NULL, node_id text NOT NULL,
 project_id text NOT NULL, released_at timestamptz,
 FOREIGN KEY(publication_id,snapshot_id,node_id,project_id) REFERENCES snapshot_publications(id,snapshot_id,node_id,project_id)
);
CREATE INDEX snapshot_transfer_references_active ON snapshot_transfer_references(snapshot_id) WHERE released_at IS NULL;
