ALTER TABLE machine_templates ADD COLUMN runtime_profile jsonb;
ALTER TABLE machine_templates ADD COLUMN runtime_profile_sha256 text;
ALTER TABLE machine_templates ADD CONSTRAINT machine_template_profile_pair CHECK ((runtime_profile IS NULL AND runtime_profile_sha256 IS NULL) OR (runtime_profile IS NOT NULL AND runtime_profile_sha256 IS NOT NULL AND jsonb_typeof(runtime_profile)='object' AND runtime_profile_sha256 ~ '^[0-9a-f]{64}$'));
