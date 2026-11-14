-- Execution checkpoints remain separate from offline disk snapshots.
ALTER TABLE machines DROP CONSTRAINT machines_desired_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_desired_state_check CHECK(desired_state IN ('running','stopped','deleted','suspended'));
ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped','deleted','suspended','resuming'));
CREATE TABLE machine_checkpoints (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_id text NOT NULL REFERENCES auth_users(id),
 source_operation_id text NOT NULL REFERENCES machine_incarnations(operation_id),
 suspend_operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 state text NOT NULL CHECK(state IN ('discovering','suspending','suspended','resuming','running','retired','cleaning')),
 discovery jsonb NOT NULL,
 discovery_expires_at timestamptz NOT NULL,
 discovery_result jsonb,
 suspend_command jsonb,
 suspend_receipt jsonb,
 resume_issuer_id text REFERENCES auth_users(id),
 resume_operation_id text UNIQUE REFERENCES operations(id),
 resume_command jsonb,
 resume_receipt jsonb,
 cleanup_operation_id text UNIQUE REFERENCES operations(id),
 cleanup_command jsonb,
 cleanup_receipt jsonb,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((cleanup_operation_id IS NULL)=(cleanup_command IS NULL)),
 CHECK(cleanup_receipt IS NULL OR cleanup_command IS NOT NULL),
 CHECK((discovery_result IS NULL)=(suspend_command IS NULL)),
 CHECK((resume_operation_id IS NULL)=(resume_command IS NULL)),
 CHECK(suspend_receipt IS NULL OR suspend_command IS NOT NULL),
 CHECK(resume_command IS NULL OR suspend_receipt IS NOT NULL),
 CHECK(resume_receipt IS NULL OR resume_command IS NOT NULL)
);
CREATE UNIQUE INDEX machine_checkpoint_active ON machine_checkpoints(machine_id) WHERE state IN ('discovering','suspending','suspended','resuming');
CREATE TABLE machine_checkpoint_reservations (
 checkpoint_id text PRIMARY KEY REFERENCES machine_checkpoints(id),
 project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id),
 disk_mib bigint NOT NULL CHECK(disk_mib>0 AND disk_mib<=1099511627776),
 released_at timestamptz,
 release_receipt jsonb,
 CHECK((released_at IS NULL)=(release_receipt IS NULL))
);
