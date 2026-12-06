-- Dead-VMM observation (INS-40). A node reports the helper's fixed VMM exit
-- class (hostruntime VMMExit*, INS-04/INS-39) for the current incarnation of
-- one of its own machines, after the helper answered that incarnation's
-- runtime lookup with 409 and a class. Evidence only: recording it changes no
-- machine, operation, reservation or capacity state, starts nothing and
-- releases nothing; stop, delete and recovery keep their own proofs. The
-- tenant sees it as the machine's vmm_exit while the incarnation stays
-- current. The class is a host-authored enum; guest bytes are never stored.
-- Retention: at most one row per reported incarnation. Every accepted report
-- first deletes up to 64 rows whose incarnation is no longer its machine's
-- current one, or whose machine is deleted.
CREATE TABLE machine_vmm_exits (
 operation_id text PRIMARY KEY REFERENCES operations(id),
 machine_id text NOT NULL REFERENCES machines(id),
 node_id text NOT NULL REFERENCES nodes(id),
 class text NOT NULL CHECK(class IN ('oom_killed_own_limit','oom_killed_ancestor','requested_stop','signaled','exited','unknown')),
 first_recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(recorded_at>=first_recorded_at)
);
CREATE INDEX machine_vmm_exits_machine ON machine_vmm_exits(machine_id,operation_id);
