-- Machine admission fixes placement. Readers may resolve the node before
-- acquiring the machine lock. A move requires a separate successor row.
CREATE FUNCTION reject_machine_node_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 RAISE EXCEPTION 'machine node is immutable'
  USING ERRCODE = '23514', CONSTRAINT = 'machines_node_write_once';
END $$;

CREATE TRIGGER machines_node_write_once BEFORE UPDATE OF node_id ON machines
 FOR EACH ROW WHEN (OLD.node_id IS DISTINCT FROM NEW.node_id)
 EXECUTE FUNCTION reject_machine_node_change();
