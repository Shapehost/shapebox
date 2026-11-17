-- Remote publication retention. A tombstone immediately fences new restore
-- admission, then waits for an explicit grace period. Collection is handed to
-- the publication's node only while no restore or source-transfer reference is
-- active and no upload in the same project can still write shared chunks. The
-- remote charge remains held until the node reports verified collection.
ALTER TABLE snapshot_publications ADD CONSTRAINT snapshot_publications_retention_identity UNIQUE(id,project_id,node_id);
CREATE TABLE snapshot_publication_tombstones (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 publication_id text NOT NULL REFERENCES snapshot_publications(id),
 project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id),
 requested_by text NOT NULL REFERENCES auth_users(id),
 tombstoned_at timestamptz NOT NULL,
 grace_until timestamptz NOT NULL,
 next_check_at timestamptz NOT NULL,
 deferred_reason text CHECK(deferred_reason IS NULL OR deferred_reason IN ('restore_reference','transfer_reference','upload_in_flight','collection_active','foreign_backend','backend_unavailable')),
 revoked_at timestamptz,
 revoke_operation_id text UNIQUE REFERENCES operations(id),
 collection_started_at timestamptz,
 collection_attempts integer NOT NULL DEFAULT 0 CHECK(collection_attempts BETWEEN 0 AND 1000000),
 collected_at timestamptz,
 collection jsonb,
 collection_sha256 bytea CHECK(collection_sha256 IS NULL OR octet_length(collection_sha256)=32),
 FOREIGN KEY(publication_id,project_id,node_id) REFERENCES snapshot_publications(id,project_id,node_id),
 CHECK(grace_until>=tombstoned_at AND next_check_at>=tombstoned_at),
 CHECK((revoked_at IS NULL)=(revoke_operation_id IS NULL)),
 CHECK(revoked_at IS NULL OR (revoked_at>=tombstoned_at AND collection_started_at IS NULL)),
 CHECK(collection_started_at IS NULL OR collection_started_at>=grace_until),
 CHECK(collected_at IS NULL OR (collection_started_at IS NOT NULL AND collected_at>=collection_started_at)),
 CHECK((collected_at IS NULL)=(collection IS NULL)),
 CHECK((collection IS NULL)=(collection_sha256 IS NULL)),
 CHECK(collection IS NULL OR jsonb_typeof(collection)='object')
);
-- At most one live (unrevoked) tombstone per publication and one active
-- collection per project: collections in a project are serialized so a chunk
-- shared by two tombstoned publications is never judged by two stale views.
CREATE UNIQUE INDEX snapshot_publication_tombstones_live ON snapshot_publication_tombstones(publication_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX snapshot_publication_collection_active ON snapshot_publication_tombstones(project_id) WHERE collection_started_at IS NOT NULL AND collected_at IS NULL;
CREATE INDEX snapshot_publication_tombstones_due ON snapshot_publication_tombstones(node_id,next_check_at) WHERE revoked_at IS NULL AND collected_at IS NULL;
-- Defense in depth for restore admission: application code checks the same
-- condition under the project quota lock that tombstoning also holds.
CREATE FUNCTION reject_tombstoned_publication_restore() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_publication_tombstones WHERE publication_id=NEW.publication_id AND revoked_at IS NULL) THEN
  RAISE EXCEPTION 'publication is tombstoned' USING ERRCODE='check_violation';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER publication_restore_tombstone_fence BEFORE INSERT ON publication_restore_references FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_publication_restore();
