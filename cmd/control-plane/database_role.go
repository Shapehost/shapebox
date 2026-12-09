package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

// roleSplitOff is the start-up line of a control plane that still logs in
// as the role owning the audit tables (SEC-07 design Q12).
const roleSplitOff = "audit_role_split: off: the control plane's database role owns the audit tables and can disable their triggers; configure database_runtime_role and migration_database_url_file (docs/operator/audit.md#database-role-split)"

// errSchemaNotCurrent is the role-split start against a schema that
// `shapebox db migrate` has not brought to this release.
var errSchemaNotCurrent = errors.New("database schema is not current for this release; run `shapebox db migrate --config FILE` as the migration account first")

// errOwnerURLReadable refuses a role-split start that could read the owner
// role's credential: the split would then stop SQL injection but not code
// running as the control-plane account.
var errOwnerURLReadable = errors.New("migration_database_url_file is readable by the control-plane account; it must belong to the migration account only (mode 0600)")

// prepareDatabase brings the database to this release before the control
// plane serves. Without the role split it applies the migrations and the
// security-floor check as before (REL-05 A3) and says that the split is off.
// With the split it never migrates or writes: the schema must already be
// current, the runtime role must pass migrations.CheckRuntimeRole, and the
// owner URL file must be unreadable to this process. Errors carry no URL.
func prepareDatabase(ctx context.Context, cfg config.Config, db *sql.DB, epoch int, w io.Writer) (migrations.SecurityFloorObservation, error) {
	if !cfg.RoleSplit() {
		floor, err := migrations.ApplyAndObserveSecurityFloor(ctx, db, epoch)
		if err == nil {
			fmt.Fprintln(w, roleSplitOff)
		}
		return floor, err
	}
	if f, err := os.Open(cfg.MigrationDatabaseURLFile); err == nil {
		f.Close()
		return migrations.SecurityFloorObservation{}, errOwnerURLReadable
	}
	// The role check first: a role without USAGE on its schema sees no
	// schema at all, and Verify could not say why.
	if err := migrations.CheckRuntimeRole(ctx, db, cfg.DatabaseRuntimeRole); err != nil {
		return migrations.SecurityFloorObservation{}, err
	}
	switch err := migrations.Verify(ctx, db); {
	case errors.Is(err, migrations.ErrMissingVersion):
		return migrations.SecurityFloorObservation{}, errSchemaNotCurrent
	case err != nil:
		return migrations.SecurityFloorObservation{}, err
	}
	status, err := migrations.ReadSecurityFloor(ctx, db)
	if err != nil {
		return migrations.SecurityFloorObservation{}, err
	}
	return migrations.SecurityFloorObservation{Epoch: epoch, Floor: status.Floor}, nil
}

// databaseStartError is the message for a failed prepareDatabase. A
// role-split refusal names roles, tables and privileges, never a URL; any
// other error may quote connection details and is replaced.
func databaseStartError(err error) error {
	var role *migrations.RuntimeRoleError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.DeadlineExceeded):
		// OPS-14/17: a migration that builds indexes on large tables can
		// pass the deadline; its transaction rolls back.
		return errors.New("database migration timed out; see docs/operator/upgrade.md for indexes to build beforehand")
	case errors.As(err, &role):
		return role
	case errors.Is(err, errSchemaNotCurrent), errors.Is(err, errOwnerURLReadable), errors.Is(err, audit.ErrSchema):
		return err
	}
	return errors.New("database initialization failed")
}

// auditRecorder is the audit writer of this process (SEC-07). Its Schema is
// the schema a fresh connection selects now, before any request is served,
// so a search_path or temporary table that SQL injection leaves in a pooled
// session later cannot take the writes (SEC-91); a temporary current schema
// is refused (audit.ErrSchema).
func auditRecorder(ctx context.Context, cfg config.Config, db *sql.DB) (audit.Recorder, error) {
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil {
		return audit.Recorder{}, err
	}
	return audit.Recorder{LockTimeout: time.Duration(cfg.AuditHeadLockTimeoutMS) * time.Millisecond, Schema: schema}, nil
}
