-- Node CA cut-over (OPS-05 K2b cutover with K3, docs/design/authority-key-rotation.md
-- §2.2, §2.6, §2.7; owner decision 2026-12-05, K4 Q7: refuse cut-over until
-- every enrolled node reports the new CA, with named exclusions).
--
-- The rotation row of 0079 gains the exclusions recorded with the cut-over:
-- the IDs of the non-revoked nodes that did not report the successor CA as
-- trusted when the administrator cut over, and that the administrator named
-- as accepted losses. The list is set exactly when the phase is cut_over
-- (possibly empty), and cleared with the rest of the rotation when retire
-- returns the row to steady. The authority.node_ca.cutover audit event and
-- one authority.node_ca.cutover_exclusion event per excluded node keep the
-- history after that.
--
-- This migration changes no existing row: a row in steady or staged keeps a
-- NULL list, and 0079 allowed no command to enter cut_over.

ALTER TABLE node_ca_rotation ADD COLUMN cut_over_excluded text[];

ALTER TABLE node_ca_rotation ADD CONSTRAINT node_ca_rotation_excluded CHECK (
 (phase='cut_over' AND cut_over_excluded IS NOT NULL) OR (phase<>'cut_over' AND cut_over_excluded IS NULL));

-- At most 256 node IDs, each 32 lowercase hex characters, no NULL member;
-- the command writes them sorted and without duplicates.
ALTER TABLE node_ca_rotation ADD CONSTRAINT node_ca_rotation_excluded_shape CHECK (
 cut_over_excluded IS NULL OR (cardinality(cut_over_excluded)<=256 AND array_position(cut_over_excluded,NULL) IS NULL
  AND array_to_string(cut_over_excluded,',') ~ '^([0-9a-f]{32}(,[0-9a-f]{32})*)?$'));
