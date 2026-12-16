-- Reserve the whole registration for one installation and project, including
-- when a private suffix separates its browser sites. The application resolves
-- the suffix list and validates the origin before appending. A reservation
-- proves neither domain control nor permission to issue a route.
CREATE TABLE preview_customer_sites (
 registration text PRIMARY KEY CHECK (length(registration)<=220 AND registration COLLATE "C" ~
  '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'),
 project_id text NOT NULL REFERENCES projects(id),
 installation bytea NOT NULL CHECK (octet_length(installation)=32 AND installation<>decode(repeat('00',32),'hex')),
 UNIQUE (registration,project_id,installation)
);

CREATE TABLE preview_customer_reservations (
 binding_id text PRIMARY KEY CHECK (binding_id COLLATE "C" ~ '^[0-9a-f]{32}$'),
 project_id text NOT NULL,
 installation bytea NOT NULL,
 registration text NOT NULL,
 generation bigint NOT NULL CHECK (generation>0),
 origin text NOT NULL CHECK (length(origin)<=234 AND origin COLLATE "C" ~
  '^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[1-9][0-9]{0,4})?$'),
 actor_id text NOT NULL REFERENCES auth_users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
 FOREIGN KEY (registration,project_id,installation) REFERENCES preview_customer_sites(registration,project_id,installation),
 UNIQUE (project_id,generation),
 -- The base is a proper subdomain. An explicit HTTPS default port is
 -- not canonical. Bound decimal input before casting it.
 CHECK (length(split_part(substr(origin,9),':',1))<=220 AND
        right(split_part(substr(origin,9),':',1),length(registration)+1)='.'||registration),
 CHECK (CASE WHEN split_part(origin,':',3)='' THEN true
             WHEN split_part(origin,':',3) ~ '^[1-9][0-9]{0,4}$' THEN
              split_part(origin,':',3)::integer<=65535 AND split_part(origin,':',3)<>'443'
             ELSE false END)
);

CREATE FUNCTION refuse_preview_customer_history_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'customer preview reservations must be retained'
  USING ERRCODE='23514',CONSTRAINT='preview_customer_history_retained';
END $$;
CREATE TRIGGER preview_customer_sites_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON preview_customer_sites
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_preview_customer_history_change();
CREATE TRIGGER preview_customer_reservations_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON preview_customer_reservations
 FOR EACH STATEMENT EXECUTE FUNCTION refuse_preview_customer_history_change();
