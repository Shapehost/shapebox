ALTER TABLE machines DROP CONSTRAINT machines_observed_state_check;
ALTER TABLE machines ADD CONSTRAINT machines_observed_state_check CHECK(observed_state IN ('pending','running','stopped'));
ALTER TABLE machines ADD COLUMN observed_at timestamptz;
ALTER TABLE machines ADD COLUMN observed_revision bigint NOT NULL DEFAULT 0 CHECK(observed_revision>=0);
ALTER TABLE machines ADD COLUMN runtime_started_at timestamptz;
ALTER TABLE machines ADD COLUMN runtime_stopped_at timestamptz;
ALTER TABLE machines ADD CONSTRAINT machines_observation_identity UNIQUE(id,node_id,operation_id);
CREATE TABLE machine_runtime_observations (
 operation_id text NOT NULL REFERENCES operations(id), report_key text NOT NULL CHECK(report_key ~ '^[0-9a-f]{32}$'), machine_id text NOT NULL REFERENCES machines(id), node_id text NOT NULL REFERENCES nodes(id), request_sha256 bytea NOT NULL CHECK(octet_length(request_sha256)=32), report jsonb NOT NULL, receipt jsonb NOT NULL, applied_revision bigint CHECK(applied_revision>0), received_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(operation_id,report_key), FOREIGN KEY(machine_id,node_id,operation_id) REFERENCES machines(id,node_id,operation_id)
);
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_event_type_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_event_type_check CHECK ((event_type='operation.requested' AND operation_revision=0) OR (event_type IN ('operation.transitioned','machine.runtime_observed') AND operation_revision>0));
-- Observation freshness is independent of admission eligibility and reservations.
CREATE VIEW machine_runtime_inventory AS SELECT m.*,
 CASE WHEN m.observed_state='stopped' THEN true WHEN m.observed_state='running' THEN COALESCE(m.observed_at>clock_timestamp()-interval '2 minutes' AND n.last_heartbeat_at>clock_timestamp()-interval '2 minutes' AND n.reported_generation=m.node_generation_sha256 AND n.revoked_at IS NULL AND n.state<>'Revoked' AND n.cert_not_after>clock_timestamp(),false) ELSE false END AS runtime_current
 FROM machines m JOIN nodes n ON n.id=m.node_id;

CREATE UNIQUE INDEX machine_runtime_applied_revision ON machine_runtime_observations(machine_id,applied_revision) WHERE applied_revision IS NOT NULL;
