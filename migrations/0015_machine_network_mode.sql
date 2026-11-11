ALTER TABLE machine_templates ADD COLUMN network_mode text NOT NULL DEFAULT '' CHECK(network_mode IN ('','restricted_ipv4_egress'));
