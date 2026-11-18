-- Shared request-rate budgets (M7-03, internal/sharedlimit). The abuse
-- budgets (login and password attempts per address and per account, node
-- redeem per address, ticket issuance and expensive project mutations per
-- user) are enforced across every control-plane process and survive
-- restarts. The in-process limiters stay in front, so floods they refuse
-- never reach this table.
--
-- One row per budget cell. A cell is a token bucket stored as its
-- theoretical arrival time (GCRA): a request is admitted when
-- greatest(tat, now()) + interval <= now() + burst * interval, and then tat
-- advances by one interval. A row whose tat is in the past is a full bucket,
-- so deleting it changes nothing; the sweeper deletes such rows in bounded
-- batches. The hot path is one primary-key upsert and never scans.
--
-- Bounded rows: keys an attacker chooses (client addresses, submitted account
-- identifiers) are aggregated into a fixed number of slots per class by a
-- keyed digest, so an address flood can create at most that many rows.
-- User-keyed classes use a 63-bit keyed digest (no aggregation) and are
-- bounded by the number of users. No row stores an address, an identifier or
-- a user id.
CREATE TABLE request_limit_cells (
 class smallint NOT NULL CHECK(class BETWEEN 1 AND 32767),
 slot bigint NOT NULL CHECK(slot >= 0),
 tat timestamptz NOT NULL,
 PRIMARY KEY(class, slot)
) WITH (fillfactor = 80);

-- The digest key. It is shared by every process (all must map a key to the
-- same cell) and secret, so nobody outside the database can choose an address
-- or identifier that lands in a victim's slot. 244 random bits from two
-- version-4 UUIDs.
CREATE TABLE request_limit_secret (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 salt bytea NOT NULL CHECK(octet_length(salt) = 32)
);
INSERT INTO request_limit_secret(salt)
 VALUES(decode(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 'hex'));
