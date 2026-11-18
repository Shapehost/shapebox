-- Publication collection at scale. A started collection's plan is handed out
-- in bounded pages, and a collection that does not fit one bounded node run
-- continues from durable progress in the next lease.
--
-- One row per tombstone that was ever handed out. Each hand-out (attempt)
-- records the exact plan bytes it computed under the project locks; pages are
-- served only from that plan, only for that attempt, only within its lease.
-- Progress is bound to plan_sha256: a hand-out whose recomputed plan differs
-- clears it, so progress never carries over to another plan. The plan bytes
-- are dropped once the collection is recorded.
CREATE TABLE snapshot_publication_collection_runs (
 tombstone_operation_id text PRIMARY KEY REFERENCES snapshot_publication_tombstones(operation_id),
 sweep boolean NOT NULL,
 attempt integer NOT NULL CHECK(attempt BETWEEN 1 AND 1000000),
 plan_sha256 text NOT NULL CHECK(plan_sha256 ~ '^[0-9a-f]{64}$'),
 plan bytea CHECK(plan IS NULL OR octet_length(plan) BETWEEN 2 AND 4194304),
 pages integer NOT NULL CHECK(pages BETWEEN 1 AND 1025),
 handed_out_at timestamptz NOT NULL,
 progress jsonb CHECK(progress IS NULL OR (jsonb_typeof(progress)='object' AND octet_length(progress::text)<=65536)),
 progress_attempt integer CHECK(progress_attempt IS NULL OR progress_attempt BETWEEN 1 AND 1000000),
 progress_at timestamptz,
 progress_reports integer NOT NULL DEFAULT 0 CHECK(progress_reports BETWEEN 0 AND 100000000),
 collected_at timestamptz,
 CHECK((progress IS NULL)=(progress_at IS NULL) AND (progress IS NULL)=(progress_attempt IS NULL)),
 CHECK(progress_attempt IS NULL OR progress_attempt<=attempt),
 CHECK((collected_at IS NULL)=(plan IS NOT NULL))
);

-- Reboot recovery fence (0047/0062) for this table: a row is written only for
-- a started collection, which hand-out never starts and reboot admission
-- never allows for a fenced machine. This trigger refuses any write whose
-- tombstone lineage resolves to a reboot-retired machine, or does not resolve.
CREATE FUNCTION reject_reboot_fenced_collection_run() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE machine text; ref text;
BEGIN
 FOREACH ref IN ARRAY CASE TG_OP WHEN 'INSERT' THEN ARRAY[NEW.tombstone_operation_id] WHEN 'DELETE' THEN ARRAY[OLD.tombstone_operation_id] ELSE ARRAY[OLD.tombstone_operation_id,NEW.tombstone_operation_id] END LOOP
  machine:=reboot_fence_lineage_machine('tombstone',ref);
  IF machine IS NULL THEN
   RAISE EXCEPTION 'reboot fence cannot resolve the machine lineage of a collection run' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
  PERFORM id FROM machines WHERE id=machine FOR SHARE;
  IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
   RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_fence_snapshot_publication_collection_runs BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_collection_runs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_collection_run();
