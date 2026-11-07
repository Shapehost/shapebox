ALTER TABLE nodes ADD COLUMN reported_generation text CHECK (reported_generation ~ '^[0-9a-f]{64}$');
ALTER TABLE nodes ADD COLUMN qualification_epoch bigint NOT NULL DEFAULT 0 CHECK (qualification_epoch >= 0);
ALTER TABLE nodes ADD COLUMN qualification_id text;
ALTER TABLE nodes ADD COLUMN qualification_valid_until timestamptz;
CREATE TABLE node_qualifications (
 id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
 node_id text NOT NULL REFERENCES nodes(id),
 request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{32}$'),
 epoch bigint NOT NULL CHECK (epoch > 0),
 generation_sha256 text NOT NULL CHECK (generation_sha256 ~ '^[0-9a-f]{64}$'),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
 receipt_sha256 text CHECK (receipt_sha256 ~ '^[0-9a-f]{64}$'),
 receipt jsonb,
 accepted_at timestamptz,
 valid_until timestamptz,
 UNIQUE(node_id,request_key),
 UNIQUE(node_id,id),
 CHECK (expires_at>issued_at),
 CHECK ((receipt IS NULL AND receipt_sha256 IS NULL AND accepted_at IS NULL AND valid_until IS NULL) OR
        (receipt IS NOT NULL AND receipt_sha256 IS NOT NULL AND accepted_at IS NOT NULL AND valid_until IS NOT NULL AND valid_until>accepted_at))
);
ALTER TABLE nodes ADD CONSTRAINT nodes_qualification_id_fk FOREIGN KEY(id,qualification_id) REFERENCES node_qualifications(node_id,id);
ALTER TABLE nodes ADD CONSTRAINT nodes_qualification_pair CHECK ((qualification_id IS NULL AND qualification_valid_until IS NULL) OR (qualification_id IS NOT NULL AND qualification_valid_until IS NOT NULL));
CREATE INDEX node_qualifications_node_idx ON node_qualifications(node_id);
