-- Drain-only cordon. maintenance still refuses every new placement on the
-- node. drain_only additionally lets machines already bound to the node be
-- resumed, stopped and deleted there, so a drain can settle suspended RAM
-- checkpoints without an unsupervised uncordon. drain_only never exists
-- without maintenance.
ALTER TABLE node_capacities
 ADD COLUMN drain_only boolean NOT NULL DEFAULT false,
 ADD CONSTRAINT node_capacities_drain_requires_maintenance CHECK(NOT drain_only OR maintenance);

-- Append-only record of every maintenance-mode change, whether made by the
-- typed transition or by a capacity configuration.
CREATE TABLE node_maintenance_transitions (
 node_id text NOT NULL REFERENCES nodes(id),
 sequence bigint NOT NULL CHECK(sequence>=1),
 from_mode text NOT NULL CHECK(from_mode IN ('unconfigured','active','draining','cordoned')),
 to_mode text NOT NULL CHECK(to_mode IN ('active','draining','cordoned')),
 source text NOT NULL CHECK(source IN ('maintenance_mode','capacity')),
 actor_id text NOT NULL REFERENCES auth_users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(node_id,sequence),
 CHECK(from_mode<>to_mode)
);
