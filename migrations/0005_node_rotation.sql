CREATE TABLE node_certificates (
 fingerprint bytea PRIMARY KEY CHECK (octet_length(fingerprint)=32),
 node_id text NOT NULL REFERENCES nodes(id),
 serial text NOT NULL,
 certificate_pem bytea NOT NULL,
 not_before timestamptz NOT NULL,
 not_after timestamptz NOT NULL CHECK (not_after > not_before),
 status text NOT NULL CHECK (status IN ('active','overlap','retired')),
 overlap_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE (node_id,fingerprint),
 CHECK ((status='overlap' AND overlap_until IS NOT NULL) OR (status<>'overlap' AND overlap_until IS NULL))
);
CREATE UNIQUE INDEX node_certificates_one_active ON node_certificates(node_id) WHERE status='active';
-- Missing original public certificates fail the entire upgrade instead of
-- silently dropping an enrolled identity. No agent private key is required.
INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status)
 SELECT n.cert_fingerprint,n.id,n.cert_serial,t.certificate_pem,n.cert_not_before,n.cert_not_after,
 CASE WHEN n.state='Revoked' THEN 'retired' ELSE 'active' END
 FROM nodes n LEFT JOIN LATERAL (
 SELECT certificate_pem FROM enrollment_tickets WHERE node_id=n.id AND consumed_at IS NOT NULL ORDER BY id LIMIT 1
 ) t ON true;
CREATE TABLE node_rotation_receipts (
 node_id text NOT NULL REFERENCES nodes(id),
 rotation_key text NOT NULL CHECK (length(rotation_key) BETWEEN 1 AND 256),
 old_fingerprint bytea NOT NULL,
 new_fingerprint bytea NOT NULL,
 csr_sha256 bytea NOT NULL CHECK (octet_length(csr_sha256)=32),
 certificate_pem bytea NOT NULL,
 ca_pem bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 acknowledged_at timestamptz,
 PRIMARY KEY (node_id,rotation_key),
 FOREIGN KEY (node_id,old_fingerprint) REFERENCES node_certificates(node_id,fingerprint),
 FOREIGN KEY (node_id,new_fingerprint) REFERENCES node_certificates(node_id,fingerprint),
 CHECK (old_fingerprint <> new_fingerprint)
);
CREATE UNIQUE INDEX node_rotation_one_pending ON node_rotation_receipts(node_id) WHERE acknowledged_at IS NULL;
