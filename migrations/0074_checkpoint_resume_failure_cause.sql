-- Typed failure cause of a failed ordinary resume attempt (CKP-12). A node
-- reports the helper's hostruntime.FailureCause (fixed enums, errno and a
-- bounded host-only message) for its own attempt without a resume receipt;
-- the latest report of an attempt replaces the earlier one.
-- Diagnostic evidence only: it changes no checkpoint, machine, operation,
-- hold or reservation state, authorizes nothing, and is not part of any
-- tenant response. Guest console bytes are never stored here. A separate
-- table keeps checkpoint_resume_attempts and its history trigger unchanged,
-- so a recorded cause can never block a later completion of the attempt.
-- Retention: every accepted report first deletes up to 64 rows recorded more
-- than 30 days earlier (oldest first), so expired rows drain faster than
-- reports add them; the index serves that bounded scan.
CREATE TABLE checkpoint_resume_failures (
 operation_id text PRIMARY KEY REFERENCES checkpoint_resume_attempts(operation_id),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object' AND octet_length(report::text)<=2048),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX checkpoint_resume_failures_recorded ON checkpoint_resume_failures(recorded_at,operation_id);
