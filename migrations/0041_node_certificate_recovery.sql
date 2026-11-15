CREATE TABLE node_certificate_recoveries (
 id text PRIMARY KEY,
 node_id text NOT NULL REFERENCES nodes(id),
 issuer_user_id text NOT NULL REFERENCES auth_users(id),
 request_key text NOT NULL,
 prior_fingerprint bytea NOT NULL CHECK(octet_length(prior_fingerprint)=32),
 csr_sha256 bytea NOT NULL CHECK(octet_length(csr_sha256)=32),
 token_hash bytea NOT NULL UNIQUE CHECK(octet_length(token_hash)=32),
 ttl_seconds bigint NOT NULL CHECK(ttl_seconds BETWEEN 60 AND 600),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 certificate_pem bytea,
 ca_pem bytea,
 new_fingerprint bytea,
 UNIQUE(issuer_user_id,request_key),
 CHECK((consumed_at IS NULL AND certificate_pem IS NULL AND ca_pem IS NULL AND new_fingerprint IS NULL) OR (consumed_at IS NOT NULL AND certificate_pem IS NOT NULL AND ca_pem IS NOT NULL AND octet_length(new_fingerprint)=32))
);

ALTER TABLE node_rotation_receipts ADD COLUMN superseded_at timestamptz;
DROP INDEX node_rotation_one_pending;
CREATE UNIQUE INDEX node_rotation_one_pending ON node_rotation_receipts(node_id) WHERE acknowledged_at IS NULL AND superseded_at IS NULL;
