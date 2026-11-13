-- Existing admissions without an issuer cannot receive fresh authority.
ALTER TABLE snapshot_publications ADD COLUMN issuer_user_id text REFERENCES auth_users(id);
ALTER TABLE snapshot_publications DROP CONSTRAINT snapshot_publications_state_check;
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_state_check CHECK(state IN ('pending','canceled','verified','released'));
CREATE TABLE snapshot_publication_dispatch (
 publication_id text PRIMARY KEY REFERENCES snapshot_publications(id),
 command jsonb NOT NULL CHECK(jsonb_typeof(command)='object'),
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 dispatched_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 result jsonb, result_sha256 bytea CHECK(result_sha256 IS NULL OR octet_length(result_sha256)=32),
 completion jsonb, release_receipt jsonb, release_sha256 bytea CHECK(release_sha256 IS NULL OR octet_length(release_sha256)=32),
 released_completion jsonb,
 CHECK((result IS NULL)=(result_sha256 IS NULL)),
 CHECK((result IS NULL)=(completion IS NULL)),
 CHECK((release_receipt IS NULL)=(release_sha256 IS NULL)),
 CHECK((release_receipt IS NULL)=(released_completion IS NULL)),
 CHECK(release_receipt IS NULL OR result IS NOT NULL)
);
