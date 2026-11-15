-- Preserve the existing fence while giving only this refusal a stable identity.
CREATE OR REPLACE FUNCTION guard_exec_retirement_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.desired_state IS DISTINCT FROM OLD.desired_state OR NEW.current_operation_id IS DISTINCT FROM OLD.current_operation_id)
 AND EXISTS(SELECT 1 FROM exec_helper_retirements WHERE machine_id=OLD.id AND NOT acknowledged)
 THEN RAISE EXCEPTION 'exec retirement acknowledgement pending' USING ERRCODE='23514', CONSTRAINT='machines_exec_retirement_pending', TABLE='machines'; END IF;
 RETURN NEW;
END $$;
