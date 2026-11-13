-- A restore pins the published objects and separately reserves import overhead.
-- Neither an uncertain import nor machine deletion silently releases these holds.
CREATE TABLE publication_restore_references (
 operation_id text PRIMARY KEY REFERENCES machine_incarnations(operation_id),
 publication_id text NOT NULL REFERENCES snapshot_publications(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id),
 project_id text NOT NULL REFERENCES projects(id),
 issuer_user_id text NOT NULL REFERENCES auth_users(id),
 staging_mib bigint NOT NULL CHECK(staging_mib=40),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 released_at timestamptz,
 CHECK(released_at IS NULL OR released_at>=created_at)
);
CREATE INDEX publication_restore_references_active ON publication_restore_references(publication_id) WHERE released_at IS NULL;
CREATE INDEX publication_restore_node_staging ON publication_restore_references(node_id) WHERE released_at IS NULL;
