package m3teardown

import "regexp"

// dbIdent is the selected installation's database identifier form (Use).
var dbIdent *regexp.Regexp

// catalogSQL runs on the maintenance database as postgres. Names are the
// selected installation's, checked against dbIdent before use.
func catalogSQL() string {
	return `SELECT json_build_object(
 'database_exists', EXISTS(SELECT 1 FROM pg_database WHERE datname='` + DatabaseName + `'),
 'role_exists', EXISTS(SELECT 1 FROM pg_roles WHERE rolname='` + DatabaseRole + `'),
 'database_owner', COALESCE((SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='` + DatabaseName + `'),''),
 'role_login', COALESCE((SELECT rolcanlogin FROM pg_roles WHERE rolname='` + DatabaseRole + `'),false),
 'role_privileged', COALESCE((SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname='` + DatabaseRole + `'),false),
 'role_owned_databases', COALESCE((SELECT json_agg(datname ORDER BY datname) FROM pg_database WHERE datdba=(SELECT oid FROM pg_roles WHERE rolname='` + DatabaseRole + `')),'[]'::json),
 'role_memberships', COALESCE((SELECT json_agg(r.rolname ORDER BY r.rolname) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE m.member=(SELECT oid FROM pg_roles WHERE rolname='` + DatabaseRole + `')),'[]'::json),
 'connections', (SELECT count(*) FROM pg_stat_activity WHERE datname='` + DatabaseName + `' AND pid<>pg_backend_pid())
);
`
}

// controlPlaneQuery is one read-only REPEATABLE READ snapshot of the typed
// workload state inside the installation's database. It issues no write.
const controlPlaneQuery = `SELECT json_build_object(
 'nodes', COALESCE((SELECT json_agg(json_build_object('id',id,'pool',pool,'state',state,'revoked',revoked_at IS NOT NULL) ORDER BY id) FROM nodes),'[]'::json),
 'machines', (SELECT count(*) FROM machines),
 'machines_not_deleted', (SELECT count(*) FROM machines WHERE desired_state<>'deleted' OR observed_state<>'deleted'),
 'machine_reservations_unreleased', (SELECT count(*) FROM machine_reservations WHERE released_at IS NULL),
 'checkpoint_reservations_unreleased', (SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL),
 'checkpoints_open', (SELECT count(*) FROM machine_checkpoints WHERE state NOT IN ('retired','aborted','running')),
 'snapshot_reservations_unreleased', (SELECT count(*) FROM snapshot_reservations WHERE released_at IS NULL),
 'publication_reservations_unreleased', (SELECT count(*) FROM snapshot_publication_reservations WHERE remote_released_at IS NULL OR staging_released_at IS NULL),
 'transfer_references_unreleased', (SELECT count(*) FROM snapshot_transfer_references WHERE released_at IS NULL),
 'public_tables', (SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'),
 'schema_present', to_regclass('public.schema_migrations') IS NOT NULL
)`

const controlPlaneSQL = "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n" + controlPlaneQuery + ";\nCOMMIT;\n"
