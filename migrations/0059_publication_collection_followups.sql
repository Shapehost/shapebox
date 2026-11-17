-- Publication collection follow-ups. node_id stays the publication's source
-- node. collector_node_id is the ONE node allowed to fetch or complete the
-- tombstone's collection; it starts as the source node and changes only
-- through an admin reassignment after that collector is revoked or declared
-- lost. A started collection carries a lease; reassignment waits for it to
-- expire so a previous collector's bounded in-flight run cannot overlap a new
-- collector's run.
ALTER TABLE snapshot_publication_tombstones ADD COLUMN collector_node_id text REFERENCES nodes(id);
ALTER TABLE snapshot_publication_tombstones ADD COLUMN collection_lease_until timestamptz;
UPDATE snapshot_publication_tombstones SET collector_node_id=node_id,collection_lease_until=CASE WHEN collection_started_at IS NOT NULL AND collected_at IS NULL THEN clock_timestamp()+interval '1 hour' END;
ALTER TABLE snapshot_publication_tombstones ALTER COLUMN collector_node_id SET NOT NULL;
ALTER TABLE snapshot_publication_tombstones ADD CONSTRAINT snapshot_publication_tombstones_lease CHECK(collection_started_at IS NULL OR collected_at IS NOT NULL OR collection_lease_until IS NOT NULL);
DROP INDEX snapshot_publication_tombstones_due;
CREATE INDEX snapshot_publication_tombstones_due ON snapshot_publication_tombstones(collector_node_id,next_check_at) WHERE revoked_at IS NULL AND collected_at IS NULL;
CREATE TABLE snapshot_publication_collection_assignments (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 tombstone_operation_id text NOT NULL REFERENCES snapshot_publication_tombstones(operation_id),
 publication_id text NOT NULL REFERENCES snapshot_publications(id),
 project_id text NOT NULL REFERENCES projects(id),
 from_node_id text NOT NULL REFERENCES nodes(id),
 to_node_id text NOT NULL REFERENCES nodes(id),
 disposition text NOT NULL CHECK(disposition IN ('source_revoked','source_declared_lost')),
 collection_started boolean NOT NULL,
 requested_by text NOT NULL REFERENCES auth_users(id),
 assigned_at timestamptz NOT NULL,
 CHECK(from_node_id<>to_node_id)
);
CREATE INDEX snapshot_publication_collection_assignments_tombstone ON snapshot_publication_collection_assignments(tombstone_operation_id,assigned_at);
