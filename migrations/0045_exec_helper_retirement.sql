ALTER TABLE machine_execs ADD COLUMN helper_retirement_eligible boolean NOT NULL DEFAULT false;
CREATE TABLE exec_helper_retirements (
 owner_operation_id text PRIMARY KEY REFERENCES machine_incarnations(operation_id),
 node_id text NOT NULL REFERENCES nodes(id),
 project_id text NOT NULL REFERENCES projects(id),
 machine_id text NOT NULL REFERENCES machines(id),
 sequence bigint NOT NULL CHECK(sequence>0),
 command jsonb NOT NULL,
 completions jsonb NOT NULL,
 receipt jsonb,
 acknowledged boolean NOT NULL DEFAULT false,
 CHECK(NOT acknowledged OR receipt IS NOT NULL)
);
CREATE INDEX exec_helper_retirements_pending ON exec_helper_retirements(node_id) WHERE NOT acknowledged;
-- The immutable batch owns its runtime lineage until the node has acknowledged
-- durable local collection. Lifecycle admission cannot strand that authority.
CREATE FUNCTION guard_exec_retirement_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.desired_state IS DISTINCT FROM OLD.desired_state OR NEW.current_operation_id IS DISTINCT FROM OLD.current_operation_id)
 AND EXISTS(SELECT 1 FROM exec_helper_retirements WHERE machine_id=OLD.id AND NOT acknowledged)
 THEN RAISE EXCEPTION 'exec retirement acknowledgement pending' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER machines_exec_retirement_fence BEFORE UPDATE ON machines FOR EACH ROW EXECUTE FUNCTION guard_exec_retirement_lifecycle();
