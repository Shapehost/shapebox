-- Immutable publication format identity; existing rows retain the original v1 tuple.
ALTER TABLE snapshot_publications
 ADD COLUMN manifest_version integer NOT NULL DEFAULT 1,
 ADD COLUMN manifest_format text NOT NULL DEFAULT 'raw-zero-v1',
 ADD COLUMN encoder_profile text NOT NULL DEFAULT '',
 ADD CONSTRAINT publication_format_tuple CHECK (
  (manifest_version=1 AND manifest_format='raw-zero-v1' AND encoder_profile='') OR
  (manifest_version=2 AND manifest_format='raw-zero-gzip-v2' AND encoder_profile='gzip-best-speed-go1.27.3-profile1')
 );
