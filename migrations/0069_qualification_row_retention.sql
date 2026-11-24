-- CP qualification row retention (docs/cp-qualification-row-retention.md
-- §6 A.1). Challenge prunes superseded node_qualifications rows of its node,
-- in its own transaction under the nodes row lock, and moves each one into a
-- body-less tombstone. The tombstone keeps every field except the receipt
-- body, so a pruned request key is never issued again, a status lookup can
-- name the pruned challenge, and an audit can check a captured challenge ID
-- and receipt hash. This migration adds no row and changes no existing row.

CREATE TABLE node_qualification_tombstones (
 id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
 node_id text NOT NULL REFERENCES nodes(id),
 request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{32}$'),
 epoch bigint NOT NULL CHECK (epoch > 0),
 generation_sha256 text NOT NULL CHECK (generation_sha256 ~ '^[0-9a-f]{64}$'),
 receipt_sha256 text CHECK (receipt_sha256 ~ '^[0-9a-f]{64}$'),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 accepted_at timestamptz,
 valid_until timestamptz,
 retired_at timestamptz,
 removed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(node_id,request_key),
 UNIQUE(node_id,id),
 CHECK (expires_at>issued_at),
 CHECK ((receipt_sha256 IS NULL AND accepted_at IS NULL AND valid_until IS NULL) OR
        (receipt_sha256 IS NOT NULL AND accepted_at IS NOT NULL AND valid_until IS NOT NULL AND valid_until>accepted_at))
);

-- The prune walks a node's rows oldest first and stops at its bound; the
-- keep window and the daily rate read the newest rows. The anchor check finds
-- a newer accepted row of the same generation. Tombstones are read by their
-- unique (node_id, request_key) and (node_id, id) indexes.
CREATE INDEX node_qualifications_issued_idx ON node_qualifications(node_id,issued_at,id);
CREATE INDEX node_qualifications_accepted_idx ON node_qualifications(node_id,generation_sha256,accepted_at) WHERE accepted_at IS NOT NULL;

-- One request key, one challenge, forever: a tombstoned key or ID is never
-- inserted again, and no live row is renamed to one.
CREATE FUNCTION reject_tombstoned_qualification() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM node_qualification_tombstones WHERE (node_id=NEW.node_id AND request_key=NEW.request_key) OR id=NEW.id) THEN
  RAISE EXCEPTION 'qualification request key was pruned' USING ERRCODE='23505',CONSTRAINT='node_qualification_key_tombstoned';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER node_qualification_key_tombstoned BEFORE INSERT OR UPDATE OF id,node_id,request_key ON node_qualifications FOR EACH ROW EXECUTE FUNCTION reject_tombstoned_qualification();

-- A row leaves node_qualifications only with its exact tombstone, checked at
-- commit. The database also keeps the keep-rules that protect a reader, so no
-- other code path can remove such a row: never a retired row (recovery
-- evidence), never an unsettled row or one whose newest timestamp is within
-- 24 h (QualificationPruneAge), and never an anchor, the newest accepted row of
-- its (generation_sha256, receipt->'host_generation') pair in the order of
-- machines/restart_generation.go. The current row is kept by the nodes FK.
CREATE FUNCTION require_qualification_tombstone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.retired_at IS NOT NULL
  OR GREATEST(OLD.expires_at,OLD.accepted_at,OLD.valid_until)>=clock_timestamp()-interval '24 hours'
  OR (OLD.accepted_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM node_qualifications n WHERE n.node_id=OLD.node_id AND n.generation_sha256=OLD.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>OLD.accepted_at OR (n.accepted_at=OLD.accepted_at AND n.id<OLD.id)) AND n.receipt->'host_generation'=OLD.receipt->'host_generation'))
  OR NOT EXISTS(SELECT 1 FROM node_qualification_tombstones t WHERE t.id=OLD.id AND t.node_id=OLD.node_id AND t.request_key=OLD.request_key AND t.epoch=OLD.epoch AND t.generation_sha256=OLD.generation_sha256 AND t.receipt_sha256 IS NOT DISTINCT FROM OLD.receipt_sha256 AND t.issued_at=OLD.issued_at AND t.expires_at=OLD.expires_at AND t.accepted_at IS NOT DISTINCT FROM OLD.accepted_at AND t.valid_until IS NOT DISTINCT FROM OLD.valid_until AND t.retired_at IS NULL) THEN
  RAISE EXCEPTION 'qualification row removed without its tombstone' USING ERRCODE='23514',CONSTRAINT='node_qualification_tombstone_required';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER node_qualification_tombstone_required AFTER DELETE ON node_qualifications DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_qualification_tombstone();

-- Tombstones are immutable, TRUNCATE included (a TRUNCATE of
-- node_qualifications or nodes must cascade to this table through its nodes
-- FK, so this trigger refuses those too). Their own retention, if it is ever
-- needed, is a later migration that keeps the key uniqueness.
CREATE FUNCTION reject_qualification_tombstone_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'qualification tombstones are immutable' USING ERRCODE='23514',CONSTRAINT='node_qualification_tombstone_immutable';
END $$;
CREATE TRIGGER node_qualification_tombstone_immutable BEFORE UPDATE OR DELETE ON node_qualification_tombstones FOR EACH ROW EXECUTE FUNCTION reject_qualification_tombstone_change();
CREATE TRIGGER node_qualification_tombstone_truncate BEFORE TRUNCATE ON node_qualification_tombstones FOR EACH STATEMENT EXECUTE FUNCTION reject_qualification_tombstone_change();
