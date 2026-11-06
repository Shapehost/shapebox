CREATE TABLE nodes (
 id text PRIMARY KEY,
 pool text NOT NULL CHECK (length(pool) BETWEEN 1 AND 128),
 state text NOT NULL DEFAULT 'Validating' CHECK (state IN ('Validating','Revoked')),
 cert_serial text NOT NULL,
 cert_fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(cert_fingerprint)=32),
 cert_not_before timestamptz NOT NULL,
 cert_not_after timestamptz NOT NULL,
 last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
 last_heartbeat_at timestamptz,
 capabilities jsonb,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 revoked_at timestamptz,
 CHECK (cert_not_after > cert_not_before)
);
CREATE TABLE enrollment_tickets (
 id text PRIMARY KEY,
 pool text NOT NULL CHECK (length(pool) BETWEEN 1 AND 128),
 issuer_user_id text NOT NULL REFERENCES auth_users(id),
 idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 256),
 requested_ttl_seconds bigint NOT NULL CHECK (requested_ttl_seconds BETWEEN 60 AND 3600),
 token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 node_id text REFERENCES nodes(id),
 csr_sha256 bytea CHECK (octet_length(csr_sha256)=32),
 certificate_pem bytea,
 certificate_der bytea,
 ca_pem bytea,
 UNIQUE (issuer_user_id,idempotency_key),
 CHECK ((consumed_at IS NULL AND node_id IS NULL AND csr_sha256 IS NULL AND certificate_pem IS NULL AND certificate_der IS NULL AND ca_pem IS NULL)
     OR (consumed_at IS NOT NULL AND node_id IS NOT NULL AND csr_sha256 IS NOT NULL AND certificate_pem IS NOT NULL AND certificate_der IS NOT NULL AND ca_pem IS NOT NULL))
);
