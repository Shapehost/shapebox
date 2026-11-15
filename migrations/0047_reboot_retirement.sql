-- Recovery authority is separate from ordinary lifecycle and remains fenced
-- after compute retirement. Storage and logical-machine holds are unchanged.
CREATE TABLE node_recovery_registrations (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 registration_sha256 text NOT NULL CHECK(registration_sha256 ~ '^[0-9a-f]{64}$'),
 registration jsonb NOT NULL,
 graph jsonb NOT NULL CHECK(octet_length(graph::text)<=16777216),
 ownership_closure jsonb NOT NULL,
 node_confirmed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE node_recovery_epochs (
 node_id text PRIMARY KEY REFERENCES nodes(id),
 epoch bigint NOT NULL CHECK(epoch>0)
);
CREATE TABLE machine_reboot_retirements (
 operation_id text PRIMARY KEY CHECK(operation_id ~ '^[0-9a-f]{32}$'),
 registration_id text NOT NULL REFERENCES node_recovery_registrations(id),
 node_id text NOT NULL REFERENCES nodes(id),
 machine_id text NOT NULL REFERENCES machines(id),
 project_id text NOT NULL REFERENCES projects(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256),
 fence_epoch bigint NOT NULL CHECK(fence_epoch>0),
 fence_sha256 text NOT NULL CHECK(fence_sha256 ~ '^[0-9a-f]{64}$'),
 fence jsonb NOT NULL,
 command jsonb NOT NULL,
 result jsonb,
 completed_at timestamptz,
 superseded_at timestamptz,
 UNIQUE(project_id,request_key),
 UNIQUE(node_id,fence_epoch),
 CHECK((result IS NULL)=(completed_at IS NULL))
);
CREATE UNIQUE INDEX machine_reboot_current ON machine_reboot_retirements(machine_id) WHERE superseded_at IS NULL;
ALTER TABLE machine_reservations ADD COLUMN reboot_compute_release_receipt jsonb;
ALTER TABLE machine_reservations ADD CHECK(reboot_compute_release_receipt IS NULL OR compute_released_at IS NOT NULL);

ALTER TABLE machines DROP CONSTRAINT machines_desired_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state IN ('running','stopped','deleted','suspended','reboot_fenced'));
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming','recovery_required','resume_refused','cold_disposed','cold_target_recovered','cold_contained_recovered','reboot_fenced','reboot_retired'));

-- SQL admission guard covers writes from existing worker paths as well as HTTP.
-- Application authorization also checks the durable fence before fresh grants.
CREATE FUNCTION reject_reboot_fenced_machine_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE machine text;
BEGIN
 IF TG_TABLE_NAME='machines' THEN machine:=NEW.id;
 ELSIF TG_TABLE_NAME='disk_snapshots' THEN machine:=NEW.source_machine_id;
 ELSIF TG_TABLE_NAME IN('snapshot_operations','snapshot_publications') THEN SELECT source_machine_id INTO STRICT machine FROM disk_snapshots WHERE id=NEW.snapshot_id;
 ELSE machine:=NEW.machine_id; END IF;
 PERFORM id FROM machines WHERE id=machine FOR SHARE;
 IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
  IF TG_TABLE_NAME='machines' AND TG_OP='UPDATE' THEN
   IF (to_jsonb(NEW)-ARRAY['desired_state','observed_state','desired_revision','observed_revision','observed_at'])=(to_jsonb(OLD)-ARRAY['desired_state','observed_state','desired_revision','observed_revision','observed_at'])
   AND NEW.desired_state='reboot_fenced' AND NEW.observed_revision=OLD.observed_revision+1 AND NEW.observed_at IS NOT NULL
   AND EXISTS(SELECT 1 FROM machine_reboot_retirements r WHERE r.machine_id=OLD.id AND r.node_id=OLD.node_id AND r.command->'selected_operation_ids' ? OLD.current_operation_id
    AND ((r.result IS NULL AND OLD.desired_state<>'reboot_fenced' AND NEW.observed_state='reboot_fenced' AND NEW.desired_revision=OLD.desired_revision+1)
      OR (r.result IS NOT NULL AND OLD.desired_state='reboot_fenced' AND OLD.observed_state='reboot_fenced' AND NEW.observed_state='reboot_retired' AND NEW.desired_revision=OLD.desired_revision)))
   THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_fence_machines BEFORE UPDATE ON machines FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_incarnations BEFORE INSERT OR UPDATE ON machine_incarnations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_checkpoints BEFORE INSERT OR UPDATE ON machine_checkpoints FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_stops BEFORE INSERT OR UPDATE ON machine_stops FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_deletions BEFORE INSERT OR UPDATE ON machine_deletions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_execs BEFORE INSERT OR UPDATE ON machine_execs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_files BEFORE INSERT OR UPDATE ON machine_files FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_file_transfers BEFORE INSERT OR UPDATE ON file_transfers FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_desktop_sessions BEFORE INSERT OR UPDATE ON desktop_sessions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_preview_routes BEFORE INSERT OR UPDATE ON preview_routes FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_terminal_sessions BEFORE INSERT OR UPDATE ON terminal_sessions FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_machine_checkpoint_cold_recoveries BEFORE INSERT OR UPDATE ON machine_checkpoint_cold_recoveries FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_disk_snapshots BEFORE INSERT OR UPDATE ON disk_snapshots FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_snapshot_operations BEFORE INSERT OR UPDATE ON snapshot_operations FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_snapshot_publications BEFORE INSERT OR UPDATE ON snapshot_publications FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
CREATE TRIGGER reboot_fence_exec_helper_retirements BEFORE INSERT OR UPDATE ON exec_helper_retirements FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_machine_write();
