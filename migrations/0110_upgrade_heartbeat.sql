-- One transient observation per node. The bytes contain the phase (1),
-- deadline in Unix microseconds (8), baseline sequence (8) and digest (32).
-- Existing nodes have no observation. This field conveys no readiness.
ALTER TABLE nodes ADD COLUMN upgrade_heartbeat bytea
 CONSTRAINT nodes_upgrade_heartbeat_size CHECK (octet_length(upgrade_heartbeat) = 49);
