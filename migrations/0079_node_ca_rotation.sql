-- Node CA rotation state (OPS-05 K2b, docs/design/authority-key-rotation.md
-- §2.2, §2.3, §2.7). The control plane keeps one rotation row and the list of
-- node CAs it has retired. The administrator commands of
-- internal/enrollment/node_ca_rotation.go are the only writers. Each one is a
-- compare-and-set on the row: it locks it, checks the phase it expects, and
-- moves generation forward by one.
--
-- Phases (design §2.2): steady is R0 and R4, staged is R1, cut_over is R2. R3
-- (drained) is not stored; it is the drain predicate over node_certificates,
-- read when retire runs. K2b has no command that enters cut_over: cut-over
-- needs the node trust-set report of K3 and the laggard policy (Q7). The
-- value is allowed here so that K3 adds a command, not a migration.
--
-- CA identities are SHA-256 values, never key bytes: ca_sha256 is the SHA-256
-- of the CA certificate's DER, the value node_certificates.issuer_sha256
-- holds (0076). spki_sha256 is the SHA-256 of the CA's SubjectPublicKeyInfo
-- re-encoded from the parsed key (crypto/x509 MarshalPKIXPublicKey), the
-- identity of #710 (node_ca_spki_sha256). A CA re-signed with the same key has
-- another ca_sha256 and the same spki_sha256, so retirement is by key.
--
-- A retired CA stays retired. node_ca_retired rows cannot be updated or
-- deleted, and the rotation row cannot be deleted. The control plane refuses
-- to start while its active or verify-only node CA has a retired key.
--
-- This migration adds one row (the steady rotation row) and changes no
-- existing row.

CREATE TABLE node_ca_rotation (
 id smallint PRIMARY KEY CONSTRAINT node_ca_rotation_singleton CHECK (id=1),
 phase text NOT NULL CONSTRAINT node_ca_rotation_phase CHECK (phase IN ('steady','staged','cut_over')),
 generation bigint NOT NULL CONSTRAINT node_ca_rotation_generation CHECK (generation>=0),
 from_ca_sha256 bytea CHECK (from_ca_sha256 IS NULL OR octet_length(from_ca_sha256)=32),
 from_spki_sha256 bytea CHECK (from_spki_sha256 IS NULL OR octet_length(from_spki_sha256)=32),
 to_ca_sha256 bytea CHECK (to_ca_sha256 IS NULL OR octet_length(to_ca_sha256)=32),
 to_spki_sha256 bytea CHECK (to_spki_sha256 IS NULL OR octet_length(to_spki_sha256)=32),
 staged_at timestamptz,
 staged_by text CHECK (staged_by IS NULL OR length(staged_by) BETWEEN 1 AND 128),
 cut_over_at timestamptz,
 cut_over_by text CHECK (cut_over_by IS NULL OR length(cut_over_by) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL,
 -- steady holds no rotation; staged and cut_over hold both identities, and
 -- the two CAs differ by certificate and by key.
 CONSTRAINT node_ca_rotation_shape CHECK (
  (phase='steady' AND from_ca_sha256 IS NULL AND from_spki_sha256 IS NULL AND to_ca_sha256 IS NULL AND to_spki_sha256 IS NULL AND staged_at IS NULL AND staged_by IS NULL AND cut_over_at IS NULL AND cut_over_by IS NULL)
  OR (phase IN ('staged','cut_over') AND from_ca_sha256 IS NOT NULL AND from_spki_sha256 IS NOT NULL AND to_ca_sha256 IS NOT NULL AND to_spki_sha256 IS NOT NULL AND staged_at IS NOT NULL AND staged_by IS NOT NULL
   AND from_ca_sha256<>to_ca_sha256 AND from_spki_sha256<>to_spki_sha256
   AND ((phase='staged' AND cut_over_at IS NULL AND cut_over_by IS NULL) OR (phase='cut_over' AND cut_over_at IS NOT NULL AND cut_over_by IS NOT NULL))))
);
INSERT INTO node_ca_rotation(id,phase,generation,updated_at) VALUES(1,'steady',0,clock_timestamp());

CREATE TABLE node_ca_retired (
 spki_sha256 bytea PRIMARY KEY CONSTRAINT node_ca_retired_spki_length CHECK (octet_length(spki_sha256)=32),
 ca_sha256 bytea NOT NULL CONSTRAINT node_ca_retired_ca_length CHECK (octet_length(ca_sha256)=32),
 retired_at timestamptz NOT NULL,
 retired_by text NOT NULL CHECK (length(retired_by) BETWEEN 1 AND 128),
 generation bigint NOT NULL CHECK (generation>0)
);

CREATE FUNCTION guard_node_ca_rotation_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'node CA rotation history is append-only' USING ERRCODE='23514',CONSTRAINT='node_ca_rotation_append_only';
END $$;
CREATE TRIGGER node_ca_retired_append_only BEFORE UPDATE OR DELETE ON node_ca_retired FOR EACH ROW EXECUTE FUNCTION guard_node_ca_rotation_history();
CREATE TRIGGER node_ca_rotation_kept BEFORE DELETE ON node_ca_rotation FOR EACH ROW EXECUTE FUNCTION guard_node_ca_rotation_history();
