CREATE TABLE file_transfers (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL REFERENCES machines(id),
 user_id text NOT NULL REFERENCES auth_users(id),
 auth_session_id text NOT NULL CHECK(length(auth_session_id) BETWEEN 1 AND 128),
 authorized_ops text[] NOT NULL DEFAULT ARRAY[]::text[],
 node_id text NOT NULL REFERENCES nodes(id),
 request_key text NOT NULL,
 request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 body jsonb NOT NULL CHECK(jsonb_typeof(body)='object' AND octet_length(body::text)<=16384),
 discovery_authorized_at timestamptz,
 cleanup_attempt_at timestamptz,
 ticket_hash bytea CHECK(ticket_hash IS NULL OR octet_length(ticket_hash)=32),
 ticket_expires_at timestamptz,
 attachment_id text,
 attachment_expires_at timestamptz,
 UNIQUE(project_id,request_key)
);
CREATE INDEX file_transfers_machine ON file_transfers(machine_id);
CREATE INDEX file_transfers_node ON file_transfers(node_id);
