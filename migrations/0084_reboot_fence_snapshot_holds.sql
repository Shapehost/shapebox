-- Extends the reboot recovery fence (0047/0062) to the snapshot and
-- publication hold tables of 0020-0025 (register CKP-06, slice F1' of
-- docs/design/reboot-inventory-remaining-families.md). 0047 fences
-- disk_snapshots, snapshot_operations and snapshot_publications by the
-- snapshot's source machine; the completeness test classified only tables
-- created after 0047, so the other nine tables of 0020-0025 had no class.
--
-- Eight carry machine lineage and are fenced here. One lineage per table:
--  - snapshot_reservations: the snapshot's source machine;
--  - snapshot_publication_reservations, snapshot_transfer_references,
--    snapshot_publication_dispatch, snapshot_publication_cancellations: the
--    publication's snapshot's source machine (the 0062 'publication' lineage);
--  - snapshot_restore_references, publication_restore_references,
--    publication_restore_aborts: the restored (target) machine only. A
--    reference is the target's hold. Keying it on the snapshot's or the
--    publication's source too would refuse deleting a restored machine whose
--    source machine is fenced: deletion releases with a COALESCE update that
--    fires on an already released row.
-- snapshot_publication_quotas is project scoped and stays unfenced.
--
-- No product path that reboot admission leaves open is refused. Most writers
-- of these rows write, in the same transaction, a row that 0047 or 0062
-- already fences (disk_snapshots, snapshot_publications, machines, a
-- publication tombstone). The others (cancellation drain, restore abort
-- request, drain and supersession) need a live snapshot or a pending
-- operation of the machine, which reboot admission refuses. This makes the
-- rule hold for any writer, including manual SQL. No row, column, constraint
-- or existing trigger changes. The node-scoped fence for the snapshot rows
-- that the node-held artifact class (slice S1) binds is left to S1, which
-- defines that binding.
CREATE FUNCTION reject_reboot_fenced_snapshot_hold_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE refs text[]:='{}'; lineage text[]:='{}'; ref text; machine text;
BEGIN
 IF TG_OP<>'DELETE' THEN refs:=array_append(refs,to_jsonb(NEW)->>TG_ARGV[1]); END IF;
 IF TG_OP<>'INSERT' THEN refs:=array_append(refs,to_jsonb(OLD)->>TG_ARGV[1]); END IF;
 FOREACH ref IN ARRAY refs LOOP
  machine:=NULL;
  IF ref IS NOT NULL THEN
   IF TG_ARGV[0]='snapshot' THEN
    SELECT d.source_machine_id INTO machine FROM disk_snapshots d WHERE d.id=ref;
   ELSE
    machine:=reboot_fence_lineage_machine(TG_ARGV[0],ref);
   END IF;
  END IF;
  IF machine IS NULL THEN
   RAISE EXCEPTION 'reboot fence cannot resolve the machine lineage of a % row',TG_TABLE_NAME USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
  lineage:=array_append(lineage,machine);
 END LOOP;
 -- Serializes with reboot admission, which locks the machine FOR UPDATE.
 -- Machines are locked in id order.
 FOR machine IN SELECT DISTINCT x FROM unnest(lineage) x ORDER BY x LOOP
  PERFORM id FROM machines WHERE id=machine FOR SHARE;
  IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
   RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER reboot_fence_snapshot_reservations BEFORE INSERT OR UPDATE OR DELETE ON snapshot_reservations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('snapshot','snapshot_id');
CREATE TRIGGER reboot_fence_snapshot_publication_reservations BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_reservations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('publication','publication_id');
CREATE TRIGGER reboot_fence_snapshot_transfer_references BEFORE INSERT OR UPDATE OR DELETE ON snapshot_transfer_references FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('publication','publication_id');
CREATE TRIGGER reboot_fence_snapshot_publication_dispatch BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_dispatch FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('publication','publication_id');
CREATE TRIGGER reboot_fence_snapshot_publication_cancellations BEFORE INSERT OR UPDATE OR DELETE ON snapshot_publication_cancellations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('publication','publication_id');
CREATE TRIGGER reboot_fence_snapshot_restore_references BEFORE INSERT OR UPDATE OR DELETE ON snapshot_restore_references FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('machine','machine_id');
CREATE TRIGGER reboot_fence_publication_restore_references BEFORE INSERT OR UPDATE OR DELETE ON publication_restore_references FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('machine','machine_id');
CREATE TRIGGER reboot_fence_publication_restore_aborts BEFORE INSERT OR UPDATE OR DELETE ON publication_restore_aborts FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_snapshot_hold_write('machine','machine_id');
