-- Desktop authority metadata only. No pixels, input, plaintext tickets or guest secrets.
CREATE TABLE desktop_sessions (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 user_id text NOT NULL REFERENCES auth_users(id), auth_session_id text NOT NULL CHECK(length(auth_session_id) BETWEEN 1 AND 128),
 node_id text NOT NULL REFERENCES nodes(id), start_operation_id text NOT NULL, assignment_id text NOT NULL,
 mode text NOT NULL CHECK(mode IN ('view','control')),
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
CREATE INDEX desktop_sessions_machine ON desktop_sessions(machine_id,expires_at) WHERE revoked_at IS NULL;
CREATE INDEX desktop_sessions_auth ON desktop_sessions(auth_session_id,expires_at) WHERE revoked_at IS NULL;
CREATE TABLE desktop_tickets (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 desktop_id text NOT NULL REFERENCES desktop_sessions(id),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 consumed_at timestamptz, attachment_id text CHECK(attachment_id ~ '^[0-9a-f]{32}$'),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '30 seconds'),
 CHECK((consumed_at IS NULL)=(attachment_id IS NULL))
);
CREATE INDEX desktop_tickets_expiry ON desktop_tickets(expires_at);
CREATE INDEX desktop_tickets_session ON desktop_tickets(desktop_id,expires_at);
CREATE TABLE desktop_attachments (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 desktop_id text NOT NULL REFERENCES desktop_sessions(id),
 identity jsonb NOT NULL,
 created_at timestamptz NOT NULL, leased_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK(leased_at>=created_at AND expires_at>leased_at AND expires_at<=leased_at+interval '30 seconds')
);
CREATE INDEX desktop_attachments_session ON desktop_attachments(desktop_id,expires_at);
