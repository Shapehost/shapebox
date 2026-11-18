-- Long-running guest exec jobs (guest protocol v2, guestexecjob contract).
-- Private command and output never enter generic operations or outbox events.
-- A job is bound to one machine incarnation; a start grant is recorded so a
-- cancel before any grant can be final without contacting the guest.
CREATE TABLE machine_exec_jobs (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id), machine_id text NOT NULL REFERENCES machines(id),
 requester_user_id text NOT NULL REFERENCES auth_users(id), request_key text NOT NULL CHECK(length(request_key) BETWEEN 1 AND 256), request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32),
 node_id text NOT NULL REFERENCES nodes(id), start_operation_id text NOT NULL, assignment_id text NOT NULL,
 command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
 max_runtime_ms bigint NOT NULL CHECK(max_runtime_ms BETWEEN 1000 AND 21600000),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, private_until timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','exited','canceled','timed_out','start_failed','rejected','lost','unknown')),
 error_code text CHECK(error_code ~ '^[a-z_]{1,64}$'),
 start_authorized_at timestamptz, cancel_requested_at timestamptz,
 command_private jsonb, observation_private jsonb,
 observation_sha256 text CHECK(observation_sha256 ~ '^[0-9a-f]{64}$'),
 observed_at timestamptz, finished_at timestamptz,
 UNIQUE(project_id,request_key),
 FOREIGN KEY(machine_id,node_id,start_operation_id,assignment_id) REFERENCES machine_incarnations(machine_id,node_id,operation_id,assignment_id),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
 CHECK(private_until>expires_at),
 CHECK((state IN ('pending','running'))=(finished_at IS NULL)),
 CHECK(state NOT IN ('pending','running') OR command_private IS NOT NULL),
 CHECK((error_code IS NOT NULL)=(state IN ('rejected','lost','unknown'))),
 CHECK(state<>'running' OR start_authorized_at IS NOT NULL),
 CHECK((observation_private IS NULL OR observation_sha256 IS NOT NULL) AND (observation_sha256 IS NULL)=(observed_at IS NULL))
);
CREATE INDEX machine_exec_jobs_node_active ON machine_exec_jobs(node_id,issued_at,id) WHERE state IN ('pending','running');
CREATE INDEX machine_exec_jobs_machine_active ON machine_exec_jobs(machine_id,start_operation_id) WHERE state IN ('pending','running');
CREATE INDEX machine_exec_jobs_private_expiry ON machine_exec_jobs(private_until) WHERE command_private IS NOT NULL OR observation_private IS NOT NULL;

-- Own reboot fence: every write (including delete) of a fenced machine's job
-- is refused, like the generic machine-lineage fence.
CREATE FUNCTION reject_reboot_fenced_exec_job_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE machine text;
BEGIN
 FOR machine IN SELECT DISTINCT x FROM unnest(CASE TG_OP WHEN 'INSERT' THEN ARRAY[NEW.machine_id] WHEN 'DELETE' THEN ARRAY[OLD.machine_id] ELSE ARRAY[OLD.machine_id,NEW.machine_id] END) x ORDER BY x LOOP
  PERFORM id FROM machines WHERE id=machine FOR SHARE;
  IF EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=machine) THEN
   RAISE EXCEPTION 'machine reboot recovery fenced' USING ERRCODE='23514',CONSTRAINT='machine_reboot_recovery_fence';
  END IF;
 END LOOP;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reboot_fence_machine_exec_jobs BEFORE INSERT OR UPDATE OR DELETE ON machine_exec_jobs FOR EACH ROW EXECUTE FUNCTION reject_reboot_fenced_exec_job_write();

-- Every path that deletes a machine (generic delete, checkpoint delete,
-- transition or ordinary-resume cleanup, publication restore abort) ends its
-- active jobs and drops every retained job command and output at once.
CREATE FUNCTION end_deleted_machine_exec_jobs() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE machine_exec_jobs SET state=CASE WHEN state IN ('pending','running') THEN 'lost' ELSE state END,
  error_code=CASE WHEN state IN ('pending','running') THEN 'machine_deleted' ELSE error_code END,
  finished_at=COALESCE(finished_at,clock_timestamp()),command_private=NULL,observation_private=NULL
 WHERE machine_id=NEW.id AND (state IN ('pending','running') OR command_private IS NOT NULL OR observation_private IS NOT NULL);
 RETURN NEW;
END $$;
CREATE TRIGGER machines_end_deleted_exec_jobs AFTER UPDATE OF desired_state ON machines FOR EACH ROW WHEN (NEW.desired_state='deleted' AND OLD.desired_state IS DISTINCT FROM 'deleted') EXECUTE FUNCTION end_deleted_machine_exec_jobs();
