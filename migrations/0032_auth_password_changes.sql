-- Durable non-secret audit history. Retention is a separate policy; never store
-- password hashes, passwords, session tokens, or replacement credentials here.
CREATE TABLE auth_password_changes (
 id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
 user_id text NOT NULL REFERENCES auth_users(id),
 method text NOT NULL CHECK (method IN ('self_service','local_administrator')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX auth_password_changes_user_time ON auth_password_changes(user_id,created_at,id);
