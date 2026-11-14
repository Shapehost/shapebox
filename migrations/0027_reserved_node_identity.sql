-- Reserve identity without creating a node or granting enrollment authority.
ALTER TABLE enrollment_tickets
 ADD COLUMN reserved_node_id text UNIQUE,
 ADD CONSTRAINT enrollment_reserved_node_format CHECK (reserved_node_id IS NULL OR reserved_node_id ~ '^[0-9a-f]{32}$'),
 ADD CONSTRAINT enrollment_reserved_node_consumption CHECK (reserved_node_id IS NULL OR node_id IS NULL OR reserved_node_id=node_id);
