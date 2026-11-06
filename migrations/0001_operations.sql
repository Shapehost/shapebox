-- Apply once through an owning migration runner. No project/auth tables exist yet;
-- project_id is an opaque authenticated scope supplied by the future API layer.
CREATE TABLE operations (
    id text PRIMARY KEY,
    project_id text NOT NULL CHECK (length(project_id) BETWEEN 1 AND 128),
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 128),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
    request_sha256 bytea NOT NULL CHECK (octet_length(request_sha256) = 32),
    desired_state jsonb NOT NULL,
    observed_state jsonb,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','succeeded','failed','canceled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, action, idempotency_key)
);
CREATE TABLE outbox_events (
    id text PRIMARY KEY,
    operation_id text NOT NULL REFERENCES operations(id),
    event_type text NOT NULL CHECK (event_type = 'operation.requested'),
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner text,
    lease_token bigint NOT NULL DEFAULT 0 CHECK (lease_token >= 0),
    lease_until timestamptz,
    delivered_at timestamptz,
    UNIQUE (operation_id, event_type),
    CHECK ((lease_owner IS NULL) = (lease_until IS NULL))
);
CREATE INDEX outbox_pending ON outbox_events(available_at, created_at, id) WHERE delivered_at IS NULL;
