-- Older claims must continue to reserve their names. A NULL commitment
-- identifies history that cannot be used to issue or verify a proof.
ALTER TABLE preview_customer_reservations
 ADD COLUMN assignment_hash bytea
 CHECK (assignment_hash IS NULL OR
        (octet_length(assignment_hash)=32 AND assignment_hash<>decode(repeat('00',32),'hex')));
