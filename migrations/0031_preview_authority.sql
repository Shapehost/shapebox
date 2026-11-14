-- Preview authority metadata only. No pixels, input, plaintext tickets or guest secrets.
CREATE TABLE preview_routes (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 user_id text NOT NULL REFERENCES auth_users(id), auth_session_id text NOT NULL CHECK(length(auth_session_id) BETWEEN 1 AND 128),
 node_id text NOT NULL REFERENCES nodes(id), start_operation_id text NOT NULL, assignment_id text NOT NULL,
 expected_host text NOT NULL UNIQUE CHECK(length(expected_host) BETWEEN 3 AND 253),
 discovery jsonb NOT NULL, discovery_result jsonb, discovery_authorized_at timestamptz,
 phase text NOT NULL CHECK(phase IN ('pending_discovery','ready','revoked')),
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256), request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 discovery_expires_at timestamptz NOT NULL CHECK(discovery_expires_at<=created_at+interval '60 seconds' AND discovery_expires_at>created_at),
 revoked_at timestamptz,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 minutes'),
 CHECK((phase='revoked')=(revoked_at IS NOT NULL)),
 CHECK(phase<>'ready' OR discovery_result IS NOT NULL),
 UNIQUE(project_id,request_key),
 FOREIGN KEY(machine_id,node_id,start_operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id)
);
CREATE INDEX preview_routes_machine ON preview_routes(machine_id,expires_at) WHERE revoked_at IS NULL;
CREATE INDEX preview_routes_auth ON preview_routes(auth_session_id,expires_at) WHERE revoked_at IS NULL;
CREATE TABLE preview_tickets (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 preview_id text NOT NULL REFERENCES preview_routes(id),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 consumed_at timestamptz, session_id text CHECK(session_id ~ '^[0-9a-f]{32}$'),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '30 seconds'),
 CHECK((consumed_at IS NULL)=(session_id IS NULL))
);
CREATE INDEX preview_tickets_expiry ON preview_tickets(expires_at);
CREATE INDEX preview_tickets_session ON preview_tickets(preview_id,expires_at);
CREATE TABLE preview_browser_sessions (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 preview_id text NOT NULL REFERENCES preview_routes(id),
 token_hash bytea NOT NULL UNIQUE CHECK(octet_length(token_hash)=32),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, revoked_at timestamptz,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '10 minutes')
);
CREATE TABLE preview_attachments (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 preview_id text NOT NULL REFERENCES preview_routes(id),
 session_id text NOT NULL REFERENCES preview_browser_sessions(id),
 identity jsonb NOT NULL,
 created_at timestamptz NOT NULL, leased_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK(leased_at>=created_at AND expires_at>leased_at AND expires_at<=leased_at+interval '30 seconds')
);
CREATE INDEX preview_attachments_session ON preview_attachments(preview_id,expires_at);
