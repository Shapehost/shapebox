-- Qualification anchor retention (docs/qualification-anchor-retention.md §2).
-- Migration 0069 never removed an anchor (the newest accepted row of its
-- (generation_sha256, receipt->'host_generation') pair) or a retired row, so
-- each new host generation added a live row for good. This migration adds an
-- immutable, body-less anchor ledger: Challenge copies an old anchor into it
-- and then moves the row into its tombstone, in one transaction. The
-- historical readers (restart, reboot ownership, transition preparation and
-- delivery, the multi-generation set) read live rows and then the ledger.
-- Retired rows are removed after 7 days; their tombstone keeps the
-- retirement key. This migration adds no row and changes no existing row.

ALTER TABLE node_qualification_tombstones ADD COLUMN retirement_key text CHECK (retirement_key ~ '^[0-9a-f]{32}$');
ALTER TABLE node_qualification_tombstones ADD CONSTRAINT node_qualification_tombstone_retirement_pair CHECK ((retired_at IS NULL) = (retirement_key IS NULL));

-- One row per compacted pair. host_generation_digest is a storage key only
-- (a host_generation is about 1.5 KB): it is an ordinary column, set and
-- checked by the insert trigger, because convert_to is not immutable and so
-- cannot be a generation expression. Readers and the delete trigger match the
-- pair with jsonb equality on host_generation, never with the digest. Two
-- spellings of one generation keep their own rows, as their anchors did.
CREATE TABLE node_qualification_anchors (
 node_id text NOT NULL REFERENCES nodes(id),
 generation_sha256 text NOT NULL CHECK (generation_sha256 ~ '^[0-9a-f]{64}$'),
 host_generation jsonb NOT NULL CHECK (jsonb_typeof(host_generation)='object' AND host_generation ? 'boot_id'),
 host_generation_digest text NOT NULL CHECK (host_generation_digest ~ '^[0-9a-f]{64}$'),
 challenge_id text NOT NULL CHECK (challenge_id ~ '^[0-9a-f]{32}$'),
 receipt_sha256 text NOT NULL CHECK (receipt_sha256 ~ '^[0-9a-f]{64}$'),
 accepted_at timestamptz NOT NULL,
 compacted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (node_id,generation_sha256,host_generation_digest),
 UNIQUE (node_id,challenge_id),
 CONSTRAINT node_qualification_anchor_tombstone FOREIGN KEY (node_id,challenge_id) REFERENCES node_qualification_tombstones(node_id,id) DEFERRABLE INITIALLY DEFERRED
);
-- The multi-generation set reads one old boot's generations.
CREATE INDEX node_qualification_anchors_boot_idx ON node_qualification_anchors(node_id,(host_generation->>'boot_id'));

-- A ledger row is never invented: its challenge must be live, accepted, of
-- the same node, with the same generation, receipt hash, acceptance time and
-- host_generation. The trigger sets the digest, or refuses a supplied one
-- that differs. It runs before ON CONFLICT is evaluated, so a conflicting
-- insert is checked too before it is skipped.
CREATE FUNCTION check_qualification_anchor() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 digest text := encode(sha256(convert_to(NEW.host_generation::text,'UTF8')),'hex');
BEGIN
 IF NEW.host_generation_digest IS NULL THEN
  NEW.host_generation_digest := digest;
 ELSIF NEW.host_generation_digest<>digest THEN
  RAISE EXCEPTION 'qualification anchor digest does not match its host_generation' USING ERRCODE='23514',CONSTRAINT='node_qualification_anchor_digest';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM node_qualifications q WHERE q.id=NEW.challenge_id AND q.node_id=NEW.node_id AND q.accepted_at IS NOT NULL AND q.accepted_at=NEW.accepted_at AND q.generation_sha256=NEW.generation_sha256 AND q.receipt_sha256=NEW.receipt_sha256 AND q.receipt->'host_generation'=NEW.host_generation) THEN
  RAISE EXCEPTION 'qualification anchor has no live accepted source' USING ERRCODE='23514',CONSTRAINT='node_qualification_anchor_source';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER node_qualification_anchor_source BEFORE INSERT ON node_qualification_anchors FOR EACH ROW EXECUTE FUNCTION check_qualification_anchor();

-- At commit, the source of each new ledger row is gone from
-- node_qualifications. With the deferred FK to its tombstone, every ledger row
-- is an accepted row removed in the same transaction, so its pair was in the
-- live pair set.
CREATE FUNCTION require_qualification_anchor_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM node_qualifications q WHERE q.id=NEW.challenge_id) THEN
  RAISE EXCEPTION 'qualification anchor source was not removed' USING ERRCODE='23514',CONSTRAINT='node_qualification_anchor_removed';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER node_qualification_anchor_removed AFTER INSERT ON node_qualification_anchors DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_qualification_anchor_removed();

-- The ledger is immutable, TRUNCATE included. TRUNCATE fires no row trigger,
-- so node_qualifications is protected through the FK graph: alone it is
-- refused (nodes.qualification_id references it); with CASCADE it reaches
-- nodes, then the tombstones and this ledger, whose TRUNCATE triggers refuse
-- the statement. A TRUNCATE of the tombstones with CASCADE reaches this table
-- through its FK. Pruning ledger rows (phase 2) would replace this guard in
-- its own migration.
CREATE FUNCTION reject_qualification_anchor_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'qualification anchors are immutable' USING ERRCODE='23514',CONSTRAINT='node_qualification_anchor_immutable';
END $$;
CREATE TRIGGER node_qualification_anchor_immutable BEFORE UPDATE OR DELETE ON node_qualification_anchors FOR EACH ROW EXECUTE FUNCTION reject_qualification_anchor_change();
CREATE TRIGGER node_qualification_anchor_truncate BEFORE TRUNCATE ON node_qualification_anchors FOR EACH STATEMENT EXECUTE FUNCTION reject_qualification_anchor_change();

-- A row leaves node_qualifications only with its exact tombstone (retirement
-- fields included), checked at commit, and only if no reader can need it
-- live: it is settled and its newest timestamp is more than 24 h old; a
-- retired row's retirement is more than 7 days old; and an accepted row
-- either has a newer accepted live row of its pair (0069's order) or its
-- pair is in the ledger. The ledger clause matches the pair with jsonb
-- equality, never the digest or the challenge ID: after A -> B -> A the
-- ledger row names an earlier challenge. So an anchor leaves
-- node_qualifications only into the ledger, whatever code path deletes it.
-- The current row is kept by the nodes FK.
CREATE OR REPLACE FUNCTION require_qualification_tombstone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.accepted_at IS NULL AND OLD.expires_at>clock_timestamp())
  OR GREATEST(OLD.expires_at,OLD.accepted_at,OLD.valid_until,OLD.retired_at)>=clock_timestamp()-interval '24 hours'
  OR (OLD.retired_at IS NOT NULL AND OLD.retired_at>=clock_timestamp()-interval '7 days')
  OR (OLD.accepted_at IS NOT NULL
      AND NOT EXISTS(SELECT 1 FROM node_qualifications n WHERE n.node_id=OLD.node_id AND n.generation_sha256=OLD.generation_sha256 AND n.accepted_at IS NOT NULL AND (n.accepted_at>OLD.accepted_at OR (n.accepted_at=OLD.accepted_at AND n.id<OLD.id)) AND n.receipt->'host_generation'=OLD.receipt->'host_generation')
      AND NOT EXISTS(SELECT 1 FROM node_qualification_anchors a WHERE a.node_id=OLD.node_id AND a.generation_sha256=OLD.generation_sha256 AND a.host_generation=OLD.receipt->'host_generation'))
  OR NOT EXISTS(SELECT 1 FROM node_qualification_tombstones t WHERE t.id=OLD.id AND t.node_id=OLD.node_id AND t.request_key=OLD.request_key AND t.epoch=OLD.epoch AND t.generation_sha256=OLD.generation_sha256 AND t.receipt_sha256 IS NOT DISTINCT FROM OLD.receipt_sha256 AND t.issued_at=OLD.issued_at AND t.expires_at=OLD.expires_at AND t.accepted_at IS NOT DISTINCT FROM OLD.accepted_at AND t.valid_until IS NOT DISTINCT FROM OLD.valid_until AND t.retired_at IS NOT DISTINCT FROM OLD.retired_at AND t.retirement_key IS NOT DISTINCT FROM OLD.retirement_key) THEN
  RAISE EXCEPTION 'qualification row removed without its tombstone' USING ERRCODE='23514',CONSTRAINT='node_qualification_tombstone_required';
 END IF;
 RETURN NULL;
END $$;
