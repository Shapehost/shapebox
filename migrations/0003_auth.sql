CREATE TABLE auth_bootstrap (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 token_hash bytea NOT NULL CHECK (octet_length(token_hash)=32),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz
);
CREATE TABLE auth_users (
 id text PRIMARY KEY,
 email text NOT NULL UNIQUE CHECK (length(email) BETWEEN 3 AND 320),
 password_hash text NOT NULL,
 platform_admin boolean NOT NULL DEFAULT false,
 disabled_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE projects (
 id text PRIMARY KEY,
 name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE project_memberships (
 project_id text NOT NULL REFERENCES projects(id),
 user_id text NOT NULL REFERENCES auth_users(id),
 role text NOT NULL CHECK (role IN ('owner','admin','operator','viewer')),
 PRIMARY KEY (project_id,user_id)
);
CREATE TABLE auth_sessions (
 id text PRIMARY KEY,
 user_id text NOT NULL REFERENCES auth_users(id),
 token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX auth_sessions_user ON auth_sessions(user_id);
