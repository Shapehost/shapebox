CREATE TABLE machine_idle_policies (
 machine_id text PRIMARY KEY REFERENCES machines(id),
 version integer NOT NULL DEFAULT 1 CHECK(version=1),
 idle_seconds integer NOT NULL DEFAULT 0 CHECK(idle_seconds=0 OR idle_seconds BETWEEN 60 AND 86400),
 max_runtime_seconds integer NOT NULL DEFAULT 0 CHECK(max_runtime_seconds=0 OR max_runtime_seconds BETWEEN 60 AND 604800),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 last_activity_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 activity_generation bigint NOT NULL,
 suspension_reason text NOT NULL DEFAULT '' CHECK(suspension_reason IN ('','user','idle','max_runtime')),
 wake_checkpoint_id text REFERENCES machine_checkpoints(id),
 wake_operation_id text,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE machine_keepalive_leases (
 id text PRIMARY KEY,
 machine_id text NOT NULL REFERENCES machines(id),
 user_id text NOT NULL REFERENCES auth_users(id),
 auth_session_id text NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
 generation bigint NOT NULL,
 request_key text NOT NULL,
 ttl_seconds integer NOT NULL CHECK(ttl_seconds BETWEEN 30 AND 300),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 released_at timestamptz,
 UNIQUE(machine_id,auth_session_id,request_key)
);
CREATE INDEX machine_keepalive_active ON machine_keepalive_leases(machine_id,expires_at) WHERE released_at IS NULL;
CREATE TABLE machine_running_intervals (
 machine_id text PRIMARY KEY REFERENCES machines(id),
 generation bigint NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Existing running machines begin the new CP-time policy interval at migration;
-- historical host timestamps are not reinterpreted as database acceptance time.
INSERT INTO machine_running_intervals(machine_id,generation)
 SELECT id,generation FROM machines WHERE observed_state='running' AND desired_state='running';

ALTER TABLE terminal_sessions ADD COLUMN idle_input_sequence bigint NOT NULL DEFAULT 0 CHECK(idle_input_sequence>=0);
CREATE TABLE machine_activity_reporters (
 machine_id text NOT NULL REFERENCES machines(id),
 auth_session_id text NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
 reporter text NOT NULL CHECK(length(reporter) BETWEEN 1 AND 64),
 generation bigint NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0),
 PRIMARY KEY(machine_id,auth_session_id,reporter)
);
