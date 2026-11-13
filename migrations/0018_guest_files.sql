-- Private guest commands never enter generic operations or outbox events.
CREATE TABLE machine_files (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 requester_user_id text NOT NULL REFERENCES auth_users(id), request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256), request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 node_id text NOT NULL REFERENCES nodes(id), start_operation_id text NOT NULL, assignment_id text NOT NULL,
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, private_until timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','completed','unknown','rejected')),
 command_private jsonb, result_private jsonb,
 result_sha256 text CHECK(result_sha256 ~ '^[0-9a-f]{64}$'), completion jsonb,
 UNIQUE(project_id,request_key),
 FOREIGN KEY(machine_id,node_id,start_operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
 CHECK(private_until=expires_at+interval '15 minutes'),
 CHECK((completion IS NULL)=(result_sha256 IS NULL)),
 CHECK(result_private IS NULL OR completion IS NOT NULL)
);
CREATE INDEX machine_files_node_pending ON machine_files(node_id,issued_at,id) WHERE completion IS NULL;
CREATE INDEX machine_files_private_expiry ON machine_files(private_until) WHERE command_private IS NOT NULL OR result_private IS NOT NULL;
