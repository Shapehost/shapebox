-- Session metadata only: never terminal bytes or guest writer leases.
-- Auth sessions are deliberately not foreign keys: auth prunes expired sessions.
CREATE TABLE terminal_sessions (
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 open_id text NOT NULL UNIQUE CHECK(open_id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 user_id text NOT NULL REFERENCES auth_users(id), auth_session_id text NOT NULL CHECK(length(auth_session_id) BETWEEN 1 AND 128),
 node_id text NOT NULL REFERENCES nodes(id), start_operation_id text NOT NULL,
 start_command_sha256 text NOT NULL CHECK(start_command_sha256 ~ '^[0-9a-f]{64}$'),
 assignment_id text NOT NULL, node_generation_sha256 text NOT NULL CHECK(node_generation_sha256 ~ '^[0-9a-f]{64}$'),
 machine_generation bigint NOT NULL CHECK(machine_generation>0), assignment_epoch bigint NOT NULL CHECK(assignment_epoch>0),
 agent_epoch text CHECK(agent_epoch ~ '^[0-9a-f]{32}$'), open_spec jsonb NOT NULL,
 phase text NOT NULL CHECK(phase IN ('pending_epoch','opening','open','uncertain','closed')),
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256), request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 attachment_id text CHECK(attachment_id ~ '^[0-9a-f]{32}$'), attachment_expires_at timestamptz,
 CHECK((attachment_id IS NULL)=(attachment_expires_at IS NULL)),
 CHECK(phase='pending_epoch' OR phase='closed' OR agent_epoch IS NOT NULL),
 UNIQUE(project_id,request_key),
 FOREIGN KEY(machine_id,node_id,start_operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id)
);
CREATE INDEX terminal_sessions_live_machine ON terminal_sessions(machine_id,expires_at) WHERE phase<>'closed';
CREATE INDEX terminal_sessions_auth ON terminal_sessions(auth_session_id,expires_at) WHERE phase<>'closed';
CREATE TABLE terminal_tickets (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32),
 terminal_id text NOT NULL REFERENCES terminal_sessions(id),
 user_id text NOT NULL REFERENCES auth_users(id), auth_session_id text NOT NULL CHECK(length(auth_session_id) BETWEEN 1 AND 128),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 machine_generation bigint NOT NULL CHECK(machine_generation>0), mode text NOT NULL CHECK(mode='control'),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 consumed_at timestamptz, attachment_id text CHECK(attachment_id ~ '^[0-9a-f]{32}$'),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '60 seconds'),
 CHECK((consumed_at IS NULL)=(attachment_id IS NULL))
);
CREATE INDEX terminal_tickets_session ON terminal_tickets(terminal_id,expires_at);
CREATE INDEX terminal_tickets_expiry ON terminal_tickets(expires_at);
