package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

const dbMigrateUsage = "usage: shapebox db migrate --config FILE [--timeout D]"

// dbCommand runs `shapebox db migrate`, the migration runner of the SEC-07
// database role split (docs/operator/audit.md#database-role-split). It reads
// the owner role's URL from migration_database_url_file, which must belong to
// the account running the command, applies every pending migration and
// raises the security floor (REL-05 A3), and in the same transaction
// reconciles the privileges of database_runtime_role. It prints one JSON
// line with no URL, password or row data.
func dbCommand(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "migrate" {
		return errors.New(dbMigrateUsage)
	}
	flags := flag.NewFlagSet("db migrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	settings := flags.String("config", "", "control-plane configuration file with database_runtime_role and migration_database_url_file")
	timeout := flags.Duration("timeout", 30*time.Minute, "overall time limit")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *settings == "" || *timeout <= 0 {
		return errors.New(dbMigrateUsage)
	}
	c, err := config.Load(*settings)
	if err != nil {
		return fmt.Errorf("invalid control-plane configuration: %w", err)
	}
	if !c.RoleSplit() {
		return errors.New("the configuration has no database role split (database_runtime_role, migration_database_url_file); without it the control plane migrates at start")
	}
	secret, err := config.ReadSecret(c.MigrationDatabaseURLFile)
	if err != nil {
		return errors.New("migration database URL file rejected: it must be a private regular file owned by the account running this command")
	}
	dsn := strings.TrimSpace(string(secret))
	clear(secret)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return errors.New("invalid migration database URL")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		return errors.New("database unavailable")
	}
	floor, err := migrations.ApplyForRuntime(ctx, db, c.DatabaseRuntimeRole, securityepoch.Current)
	var role *migrations.RuntimeRoleError
	switch {
	case errors.As(err, &role):
		return role
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("database migration timed out; nothing was applied; see docs/operator/upgrade.md for indexes to build beforehand")
	case errors.Is(err, migrations.ErrUnknownVersion):
		return errors.New("database contains a migration this release does not know (newer database)")
	case errors.Is(err, migrations.ErrDrift):
		return errors.New("recorded migration name or checksum differs from this release")
	case err != nil:
		// Driver errors may quote connection details; report a fixed reason.
		return errors.New("database migration failed; nothing was applied")
	}
	if m := floor.Message(); m != "" {
		fmt.Fprintln(os.Stderr, m)
	}
	b, err := json.Marshal(map[string]any{"migrated_version": migrations.Version, "runtime_role": c.DatabaseRuntimeRole, "security_floor": floor.Floor, "security_floor_raised": floor.Raised})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(b))
	return err
}
