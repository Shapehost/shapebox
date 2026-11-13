-- Cancellation after dispatch fences fresh authority but retains all holds until
-- the authenticated node drains its worker and acknowledges helper release.
ALTER TABLE snapshot_publications DROP CONSTRAINT snapshot_publications_state_check;
ALTER TABLE snapshot_publications DROP CONSTRAINT snapshot_publications_check;
ALTER TABLE snapshot_publications DROP CONSTRAINT snapshot_publications_check1;
ALTER TABLE snapshot_publications DROP CONSTRAINT snapshot_publications_check2;
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_state_check CHECK(state IN ('pending','canceled','verified','released','canceling','canceled_dispatched'));
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_cancel_time_check CHECK((state IN ('canceled','canceled_dispatched'))=(canceled_at IS NOT NULL));
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_cancel_operation_check CHECK((state IN ('canceled','canceling','canceled_dispatched'))=(cancel_operation_id IS NOT NULL));
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_cancel_dispatch_check CHECK((state<>'canceled' OR dispatch_started_at IS NULL) AND (state NOT IN ('canceling','canceled_dispatched') OR dispatch_started_at IS NOT NULL));
CREATE TABLE snapshot_publication_cancellations (
 publication_id text PRIMARY KEY REFERENCES snapshot_publication_dispatch(publication_id),
 cancel_operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 cancellation jsonb NOT NULL CHECK(jsonb_typeof(cancellation)='object'),
 cancellation_sha256 bytea NOT NULL CHECK(octet_length(cancellation_sha256)=32),
 requested_at timestamptz NOT NULL,
 remote_cleanup_required boolean NOT NULL DEFAULT true CHECK(remote_cleanup_required),
 drained_completion jsonb,
 release_receipt jsonb,
 release_sha256 bytea CHECK(release_sha256 IS NULL OR octet_length(release_sha256)=32),
 released_completion jsonb,
 CHECK(drained_completion IS NULL OR jsonb_typeof(drained_completion)='object'),
 CHECK((release_receipt IS NULL)=(release_sha256 IS NULL)),
 CHECK((release_receipt IS NULL)=(released_completion IS NULL)),
 CHECK(release_receipt IS NULL OR drained_completion IS NOT NULL)
);
CREATE INDEX snapshot_publications_canceling ON snapshot_publications(node_id,created_at,id) WHERE state='canceling';
