-- Audit event chain (SEC-07 slice S1, docs/design/audit-log.md §2, §3.1, §4.1).
--
-- audit_events is append-only. Each row is written by internal/audit
-- (RecordAndCommit) in the same transaction as the action it records, and
-- carries a SHA-256 hash chain: row_hash(n) = SHA-256("agents-cloud/audit/v1"
-- 0x00 || canonical(row n) || prev_hash(n)). audit_chain_head is the single
-- row that holds the tip; every writer locks it last, appends, advances it
-- and commits.
--
-- Genesis. The migration inserts the head at seq 0 with 32 zero bytes, so
-- prev_hash of the first event is 32 zero bytes (design §3.1). Every action
-- taken before this migration is pre-chain: it is recorded only in its own
-- state tables (operations, sessions, receipts), and no event is backfilled
-- for it, because the actor of most of those rows is unknown (design §1).
-- This migration changes no existing row.
--
-- Not in this slice. The per-row MAC, signed checkpoints and off-host anchors
-- (design §3.1, §3.3; human questions Q1, Q2, Q4) add columns or tables in a
-- later slice, as do the subject side table (Q1, Q3) and partitioning by seq
-- (needed only for prune, Q3; the backup inventory accepts no partitioned
-- table). Until then the chain shows edits, deletions, insertions and
-- reorders made without re-hashing the rows after them. A writer that
-- re-hashes the suffix is not detected (no secret is involved yet).
--
-- The triggers stop application bugs, not the database role that owns the
-- tables (design §1, §3.5 and Q12): that role can disable them.

CREATE TABLE audit_events (
 seq bigint PRIMARY KEY CHECK (seq > 0),
 event_id text NOT NULL UNIQUE CHECK (event_id ~ '^[0-9a-f]{32}$'),
 schema smallint NOT NULL CHECK (schema = 1),
 occurred_at timestamptz NOT NULL,
 actor_kind text NOT NULL CHECK (actor_kind IN ('user','node','operator_cli','system','anonymous')),
 actor_id text NOT NULL CHECK (octet_length(actor_id) <= 128),
 authn_method text NOT NULL CHECK (authn_method IN ('password','oidc','bootstrap','session','node_mtls','ticket','local_cli','api_key','none')),
 auth_session_id text NOT NULL CHECK (octet_length(auth_session_id) <= 128),
 node_cert_fingerprint bytea NOT NULL CHECK (octet_length(node_cert_fingerprint) IN (0,32)),
 platform_admin boolean NOT NULL,
 action text NOT NULL CHECK (octet_length(action) <= 64 AND action ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
 outcome text NOT NULL CHECK (outcome IN ('succeeded','refused','failed','accepted')),
 reason_code text NOT NULL CHECK (reason_code ~ '^[a-z0-9_.]{0,64}$'),
 project_id text NOT NULL CHECK (octet_length(project_id) <= 128),
 target_kind text NOT NULL CHECK (target_kind ~ '^[a-z][a-z_]{0,31}$'),
 target_id text NOT NULL CHECK (octet_length(target_id) <= 257),
 operation_id text NOT NULL CHECK (octet_length(operation_id) <= 128),
 request_id text NOT NULL CHECK (octet_length(request_id) <= 128),
 details jsonb NOT NULL CHECK (jsonb_typeof(details) = 'object' AND octet_length(details::text) <= 2048),
 prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
 row_hash bytea NOT NULL UNIQUE CHECK (octet_length(row_hash) = 32)
);
CREATE INDEX audit_events_project ON audit_events (project_id, seq) WHERE project_id <> '';
CREATE INDEX audit_events_target ON audit_events (target_kind, target_id, seq);

CREATE TABLE audit_chain_head (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 seq bigint NOT NULL CHECK (seq >= 0),
 row_hash bytea NOT NULL CHECK (octet_length(row_hash) = 32)
);
INSERT INTO audit_chain_head (singleton, seq, row_hash) VALUES (true, 0, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);

CREATE FUNCTION refuse_audit_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'audit records are append-only' USING ERRCODE='23514',CONSTRAINT='audit_append_only';
END $$;
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_audit_change();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change();
CREATE TRIGGER audit_chain_head_kept BEFORE DELETE ON audit_chain_head FOR EACH ROW EXECUTE FUNCTION refuse_audit_change();
CREATE TRIGGER audit_chain_head_no_truncate BEFORE TRUNCATE ON audit_chain_head FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change();

-- A new event must extend the chain: seq 1 links to the zero hash, and every
-- later seq links to the row_hash of seq-1. With the primary key this keeps
-- seq contiguous and every prev_hash pointing at its predecessor. It does not
-- check the hash itself; the verifier does (shapebox audit verify).
CREATE FUNCTION check_audit_event_link() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.seq = 1 THEN
  IF NEW.prev_hash <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea THEN
   RAISE EXCEPTION 'first audit event must link to genesis' USING ERRCODE='23514',CONSTRAINT='audit_event_link';
  END IF;
 ELSIF NOT EXISTS (SELECT 1 FROM audit_events WHERE seq = NEW.seq - 1 AND row_hash = NEW.prev_hash) THEN
  RAISE EXCEPTION 'audit event does not extend the chain' USING ERRCODE='23514',CONSTRAINT='audit_event_link';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER audit_events_link BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION check_audit_event_link();

-- The head only moves forward, and only onto the newest existing event.
CREATE FUNCTION check_audit_chain_head() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.seq <= OLD.seq OR NOT EXISTS (SELECT 1 FROM audit_events WHERE seq = NEW.seq AND row_hash = NEW.row_hash) OR EXISTS (SELECT 1 FROM audit_events WHERE seq > NEW.seq) THEN
  RAISE EXCEPTION 'audit chain head must advance onto an existing event' USING ERRCODE='23514',CONSTRAINT='audit_chain_head_advance';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER audit_chain_head_advance BEFORE UPDATE ON audit_chain_head FOR EACH ROW EXECUTE FUNCTION check_audit_chain_head();
