-- SNP-06/SNP-13 Q4. The last collector report may identify an access key
-- by digest. Existing reports have no fingerprint until the node supplies one.
ALTER TABLE snapshot_publication_collector_reports
 ADD COLUMN access_key_id_sha256 text
 CONSTRAINT publication_collector_access_key_id_sha256 CHECK (
  access_key_id_sha256 IS NULL OR (
   backend_id IS NOT NULL AND credential_role IS NOT NULL
   AND access_key_id_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'
  )
 );
