CREATE TABLE node_capacities (
 node_id text PRIMARY KEY REFERENCES nodes(id), vcpus bigint NOT NULL CHECK(vcpus BETWEEN 1 AND 1000000), memory_mib bigint NOT NULL CHECK(memory_mib BETWEEN 1 AND 1099511627776), disk_mib bigint NOT NULL CHECK(disk_mib BETWEEN 1 AND 1099511627776), maintenance boolean NOT NULL DEFAULT false
);
CREATE TABLE project_quotas (
 project_id text PRIMARY KEY REFERENCES projects(id), pool text NOT NULL CHECK(length(pool) BETWEEN 1 AND 128), machines bigint NOT NULL CHECK(machines BETWEEN 1 AND 1000000), vcpus bigint NOT NULL CHECK(vcpus BETWEEN 1 AND 1000000), memory_mib bigint NOT NULL CHECK(memory_mib BETWEEN 1 AND 1099511627776), disk_mib bigint NOT NULL CHECK(disk_mib BETWEEN 1 AND 1099511627776)
);
CREATE TABLE machine_templates (
 id text PRIMARY KEY, issuer_user_id text NOT NULL REFERENCES auth_users(id), request_key text NOT NULL, request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32), name text NOT NULL CHECK(length(name) BETWEEN 1 AND 128), pool text NOT NULL CHECK(length(pool) BETWEEN 1 AND 128), artifact_policy_id text NOT NULL REFERENCES node_artifact_policies(id), vcpus bigint NOT NULL CHECK(vcpus BETWEEN 1 AND 1024), memory_mib bigint NOT NULL CHECK(memory_mib BETWEEN 1 AND 1073741824), overhead_mib bigint NOT NULL CHECK(overhead_mib BETWEEN 1 AND 1073741824), disk_mib bigint NOT NULL CHECK(disk_mib BETWEEN 1 AND 1099511627776), snapshot_mib bigint NOT NULL CHECK(snapshot_mib BETWEEN 1 AND 1099511627776), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(issuer_user_id,request_key)
);
CREATE TABLE machines (
 id text PRIMARY KEY, project_id text NOT NULL REFERENCES projects(id), template_id text NOT NULL REFERENCES machine_templates(id), operation_id text NOT NULL UNIQUE REFERENCES operations(id), assignment_id text NOT NULL UNIQUE, node_id text NOT NULL REFERENCES nodes(id), node_generation_sha256 text NOT NULL CHECK(node_generation_sha256 ~ '^[0-9a-f]{64}$'), generation bigint NOT NULL CHECK(generation=1), assignment_epoch bigint NOT NULL CHECK(assignment_epoch=1), desired_state text NOT NULL CHECK(desired_state='running'), observed_state text NOT NULL CHECK(observed_state='pending'), created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(id,node_id,project_id)
);
CREATE TABLE machine_reservations (
 machine_id text PRIMARY KEY REFERENCES machines(id), node_id text NOT NULL REFERENCES nodes(id), project_id text NOT NULL REFERENCES projects(id), vcpus bigint NOT NULL CHECK(vcpus>0), memory_mib bigint NOT NULL CHECK(memory_mib>0), disk_mib bigint NOT NULL CHECK(disk_mib>0), released_at timestamptz, FOREIGN KEY(machine_id,node_id,project_id) REFERENCES machines(id,node_id,project_id)
);
CREATE INDEX machine_reservations_node ON machine_reservations(node_id) WHERE released_at IS NULL;
CREATE INDEX machine_reservations_project ON machine_reservations(project_id) WHERE released_at IS NULL;
CREATE INDEX machines_project ON machines(project_id,id);
