-- Revision CAS and idempotent transition receipts; these are control-plane
-- observations, not proof of remote-runtime execution or fencing.
ALTER TABLE operations ADD COLUMN revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0);

CREATE TABLE operation_transitions (
    operation_id text NOT NULL REFERENCES operations(id),
    transition_key text NOT NULL CHECK (length(transition_key) BETWEEN 1 AND 256),
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    expected_revision bigint NOT NULL CHECK (expected_revision >= 0),
    resulting_revision bigint NOT NULL CHECK (resulting_revision > 0),
    target_status text NOT NULL CHECK (target_status IN ('running','succeeded','failed','canceled')),
    observed_state jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (operation_id, transition_key),
    UNIQUE (operation_id, resulting_revision),
    CHECK (resulting_revision - 1 = expected_revision)
);

ALTER TABLE outbox_events ADD COLUMN operation_revision bigint NOT NULL DEFAULT 0 CHECK (operation_revision >= 0);
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_event_type_check;
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_operation_id_event_type_key;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_event_type_check
    CHECK ((event_type = 'operation.requested' AND operation_revision = 0)
        OR (event_type = 'operation.transitioned' AND operation_revision > 0));
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_operation_event_revision_key
    UNIQUE (operation_id, event_type, operation_revision);
