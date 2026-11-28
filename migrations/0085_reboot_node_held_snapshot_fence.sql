-- Node-scoped reboot fence for the snapshot rows a reboot registration binds
-- as node-held artifacts (register CKP-06, slice S1 of
-- docs/design/reboot-inventory-remaining-families.md, §3.1 b and F11). A
-- registration whose graph carries paired snapshots reads every scoped
-- disk_snapshots row on its node and its snapshot_reservations row FOR SHARE
-- and records each bound snapshot ID in its ownership closure ('snapshots').
-- The 0047 and 0084 triggers key a snapshot row on its source machine's
-- reboot fence, so a snapshot whose source is deleted or not selected is not
-- fenced by them.
--
-- This trigger refuses any insert, update or delete of a disk_snapshots or
-- snapshot_reservations row that a registration on the row's node binds, for
-- the lifetime of that registration (until its expires_at). Every later
-- registration use (confirmation, retirement or collection admission)
-- re-reads the rows under a fresh registration. Registration only preserves
-- these rows: nothing here retires, collects or releases a snapshot hold.
--
-- No row, column, constraint or existing trigger changes. The trigger has no
-- WHEN clause.
CREATE FUNCTION reject_reboot_bound_snapshot_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE ids text[]:='{}'; nodes text[]:='{}'; i integer;
BEGIN
 IF TG_OP<>'DELETE' THEN ids:=array_append(ids,to_jsonb(NEW)->>TG_ARGV[0]); nodes:=array_append(nodes,NEW.node_id); END IF;
 IF TG_OP<>'INSERT' THEN ids:=array_append(ids,to_jsonb(OLD)->>TG_ARGV[0]); nodes:=array_append(nodes,OLD.node_id); END IF;
 FOR i IN 1..array_length(ids,1) LOOP
  IF EXISTS(SELECT 1 FROM node_recovery_registrations r WHERE r.node_id=nodes[i] AND r.ownership_closure->'snapshots' @> jsonb_build_array(jsonb_build_object('snapshot_id',ids[i])) AND (r.registration->>'expires_at')::timestamptz>clock_timestamp()) THEN
   RAISE EXCEPTION 'snapshot bound by a reboot registration' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;

CREATE TRIGGER reboot_node_fence_disk_snapshots BEFORE INSERT OR UPDATE OR DELETE ON disk_snapshots FOR EACH ROW EXECUTE FUNCTION reject_reboot_bound_snapshot_write('id');
CREATE TRIGGER reboot_node_fence_snapshot_reservations BEFORE INSERT OR UPDATE OR DELETE ON snapshot_reservations FOR EACH ROW EXECUTE FUNCTION reject_reboot_bound_snapshot_write('snapshot_id');
