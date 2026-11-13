CREATE TABLE publication_restore_aborts (
 operation_id text PRIMARY KEY REFERENCES publication_restore_references(operation_id),
 abort_operation_id text NOT NULL UNIQUE REFERENCES operations(id),
 machine_id text NOT NULL UNIQUE REFERENCES machines(id),
 abort jsonb NOT NULL CHECK(jsonb_typeof(abort)='object'),
 abort_sha256 text NOT NULL CHECK(abort_sha256 ~ '^[0-9a-f]{64}$'),
 requested_at timestamptz NOT NULL,
 drained_at timestamptz,
 superseded_at timestamptz,
 receipt jsonb,
 receipt_sha256 bytea CHECK(receipt_sha256 IS NULL OR octet_length(receipt_sha256)=32),
 released_at timestamptz,
 CHECK(superseded_at IS NULL OR (superseded_at>=requested_at AND receipt IS NULL AND released_at IS NULL)),
 CHECK(drained_at IS NULL OR drained_at>=requested_at),
 CHECK((receipt IS NULL)=(receipt_sha256 IS NULL)),
 CHECK((receipt IS NULL)=(released_at IS NULL)),
 CHECK(released_at IS NULL OR (drained_at IS NOT NULL AND released_at>=drained_at))
);
