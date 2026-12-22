-- A route pins one immutable reservation and therefore its exact generation.
-- NULL keeps existing shared routes unbound. The link proves neither current
-- domain control nor permission to serve traffic.
ALTER TABLE preview_customer_reservations
 ADD UNIQUE (binding_id,project_id);

ALTER TABLE preview_routes
 ADD COLUMN customer_binding_id text,
 ADD FOREIGN KEY (customer_binding_id,project_id)
 REFERENCES preview_customer_reservations(binding_id,project_id);

CREATE FUNCTION reject_preview_customer_route_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 IF
  OLD.customer_binding_id IS DISTINCT FROM NEW.customer_binding_id OR
  (OLD.customer_binding_id IS NOT NULL AND
   ROW(OLD.id,OLD.project_id,OLD.machine_id,OLD.request_key,OLD.request_sha256,OLD.expected_host)
   IS DISTINCT FROM
   ROW(NEW.id,NEW.project_id,NEW.machine_id,NEW.request_key,NEW.request_sha256,NEW.expected_host)) THEN
  RAISE EXCEPTION 'customer preview route binding and identity are immutable'
   USING ERRCODE = '23514', CONSTRAINT = 'preview_customer_route_immutable';
 END IF;
 RETURN NEW;
END $$;

-- Binding is fixed at insert, even for an unbound route. Discovery, revocation
-- and pruning retain their existing behavior.
CREATE TRIGGER preview_customer_route_immutable BEFORE UPDATE ON preview_routes
 FOR EACH ROW
 EXECUTE FUNCTION reject_preview_customer_route_change();
