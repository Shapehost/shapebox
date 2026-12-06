-- Read-only damage diagnosis of a held checkpoint (register CKP-10, slice S1
-- of docs/design/checkpoint-damaged-recovery.md §2.1 and §7.1).
--
-- When a node's refusal probe of its own pre-claim resume gets no helper
-- observation, the node may ask for a damage probe. The control plane keeps
-- the pending challenge in checkpoint_damage_probes (one per checkpoint,
-- replaced when it expires) and records each accepted diagnosis in
-- checkpoint_damage_diagnoses: append-only, keyed by challenge, at most one
-- per checkpoint per D5 spacing (default 10 minutes) and at most 64 per
-- checkpoint (enforced by the control plane).
--
-- A diagnosis changes no checkpoint, machine, reservation or hold, and
-- authorizes nothing: the damage fence (S2) and the later recovery and
-- disposal slices act on it. Diagnoses are retained (owner decision Q4d,
-- 2026-12-05: at least one year and for the life of the machine row): no
-- UPDATE, DELETE or TRUNCATE.
CREATE TABLE checkpoint_damage_probes (
 checkpoint_id text PRIMARY KEY REFERENCES machine_checkpoints(id),
 challenge_id text NOT NULL UNIQUE CHECK(challenge_id ~ '^[0-9a-f]{32}$'),
 probe jsonb NOT NULL CHECK(jsonb_typeof(probe)='object' AND octet_length(probe::text)<=65536),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 CHECK(expires_at>issued_at AND expires_at-issued_at<=interval '30 seconds'),
 CHECK(probe->>'challenge_id'=challenge_id AND probe->>'trigger'='resume_preclaim')
);

CREATE TABLE checkpoint_damage_diagnoses (
 challenge_id text PRIMARY KEY CHECK(challenge_id ~ '^[0-9a-f]{32}$'),
 checkpoint_id text NOT NULL REFERENCES machine_checkpoints(id),
 machine_id text NOT NULL REFERENCES machines(id),
 project_id text NOT NULL REFERENCES projects(id),
 node_id text NOT NULL REFERENCES nodes(id),
 trigger text NOT NULL CHECK(trigger IN ('resume_preclaim')),
 class text NOT NULL CHECK(class IN ('intact','d1_same_inode_digest','d2_digest_mismatch','d3_missing_or_extra','d4_substituted','d5_unreadable','d6_legacy','d7_invalid_provenance','unclassified')),
 diagnosis_sha256 text NOT NULL CHECK(diagnosis_sha256 ~ '^[0-9a-f]{64}$'),
 observation jsonb NOT NULL CHECK(jsonb_typeof(observation)='object' AND octet_length(observation::text)<=131072),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(observation->'probe'->>'challenge_id'=challenge_id AND observation->'diagnosis'->>'checkpoint_id'=checkpoint_id AND observation->'diagnosis'->>'class'=class AND observation->'diagnosis'->>'trigger'=trigger)
);
CREATE INDEX checkpoint_damage_diagnoses_checkpoint ON checkpoint_damage_diagnoses(checkpoint_id,recorded_at);
CREATE INDEX checkpoint_damage_diagnoses_machine ON checkpoint_damage_diagnoses(machine_id,recorded_at);

CREATE FUNCTION refuse_checkpoint_damage_diagnosis_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'checkpoint damage diagnoses are retained and immutable' USING ERRCODE='23514';
END $$;
CREATE TRIGGER checkpoint_damage_diagnosis_immutable BEFORE UPDATE OR DELETE ON checkpoint_damage_diagnoses FOR EACH ROW EXECUTE FUNCTION refuse_checkpoint_damage_diagnosis_change();
CREATE TRIGGER checkpoint_damage_diagnosis_truncate BEFORE TRUNCATE ON checkpoint_damage_diagnoses FOR EACH STATEMENT EXECUTE FUNCTION refuse_retained_history_truncate();
