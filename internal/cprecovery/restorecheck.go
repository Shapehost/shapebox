package cprecovery

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
)

// RestoreCheckOptions selects a backup and a scratch PostgreSQL server. The
// URL in DatabaseURLFile names a maintenance database on that server and a
// role that may create databases; it is never the installation's own URL.
type RestoreCheckOptions struct {
	Backup               string
	BackupManifestSHA256 string // Optional independently retained digest of the selected manifest.
	DatabaseURLFile      string
	PostgresBin          string
	Timeout              time.Duration
}

// RestoreCheck is the sanitized result of one restore verification. Database
// is the random scratch database name; it carries no installation data.
type RestoreCheck struct {
	Database string `json:"scratch_database"`
	Tables   int    `json:"tables"`
	Rows     int64  `json:"rows"`
	Millis   int64  `json:"duration_ms"`
	Dropped  bool   `json:"scratch_database_dropped"`
}

var localeValue = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

// VerifyRestore proves a backup restores: after the sealed-file checks of
// VerifyBackup it creates one new, randomly named database with the backup's
// encoding and collation, runs the same pg_restore as Restore into it,
// re-checks the migration identities and compares the restored inventory with
// the backup's. Cleanup checks the recorded name and OID before dropping
// by name, then verifies that neither remains. The scratch server must
// exclude concurrent database renames and replacements during cleanup.
// This checks publication references in the metadata dump without reading
// remote objects, installing keys or fencing the scratch database.
func VerifyRestore(ctx context.Context, o RestoreCheckOptions) (r RestoreCheck, err error) {
	started := time.Now()
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	v, err := VerifyBackupPinned(o.Backup, o.BackupManifestSHA256)
	if err != nil {
		return r, err
	}
	t, err := locateTools(o.PostgresBin)
	if err != nil {
		return r, refuse("restore_check", err.Error())
	}
	restoreVersion, err := restoreTool(ctx, "restore_check", t, v)
	if err != nil {
		return r, err
	}
	d := v.Inventory.Database
	if !localeValue.MatchString(d.Encoding) || !localeValue.MatchString(d.Collation) || !localeValue.MatchString(d.Ctype) {
		return r, refuse("restore_check", "backup encoding or collation is not a plain locale name")
	}
	secret, err := config.ReadSecret(o.DatabaseURLFile)
	if err != nil {
		return r, refuse("restore_check", "scratch database URL must be a protected private file")
	}
	dsn := strings.TrimSpace(string(secret))
	clear(secret)
	conn, err := parseConnection(dsn)
	if err != nil {
		return r, refuse("restore_check", "scratch "+err.Error())
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil {
		return r, refuse("restore_check", "invalid scratch database URL")
	}
	delete(base.RuntimeParams, "search_path")
	admin := stdlib.OpenDB(*base.Copy())
	admin.SetMaxOpenConns(1)
	defer admin.Close()
	server, err := serverVersion(ctx, admin)
	if err != nil {
		return r, refuse("restore_check", "scratch "+err.Error())
	}
	if err = checkRestoreServer("restore_check", restoreVersion, server); err != nil {
		return r, err
	}

	// A role without CREATEDB is named before anything is created.
	if err = createDatabasePrivilege(ctx, admin, "restore_check"); err != nil {
		return r, err
	}
	list, removeList, err := restoreList(ctx, t, v)
	if err != nil {
		return r, refuse("restore_check", err.Error())
	}
	defer removeList()

	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return r, refuse("restore_check", "random name unavailable")
	}
	r.Database = "ac_backup_verify_" + hex.EncodeToString(random[:])
	ident := pgx.Identifier{r.Database}.Sanitize()
	create := "CREATE DATABASE " + ident + " TEMPLATE template0 ENCODING '" + d.Encoding + "' LC_COLLATE '" + d.Collation + "' LC_CTYPE '" + d.Ctype + "'"
	if _, err = admin.ExecContext(ctx, create); err != nil {
		r.Database = ""
		return r, refuse("restore_check", "scratch server refused to create a database with the backup's encoding and collation")
	}
	var oid uint32
	if err = admin.QueryRowContext(ctx, `SELECT oid FROM pg_database WHERE datname=$1`, r.Database).Scan(&oid); err != nil {
		return r, refuse("restore_check", "scratch database identity unavailable; investigate "+r.Database+" before manual cleanup")
	}
	// Always attempt cleanup under its own budget, even if the restore
	// or comparison failed or the deadline passed.
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		cleanupErr := dropScratch(cleanup, admin, r.Database, oid)
		r.Dropped = cleanupErr == nil
		err = restoreCheckResult(err, cleanupErr)
	}()

	scratchCfg := base.Copy()
	scratchCfg.Database = r.Database
	db := stdlib.OpenDB(*scratchCfg)
	db.SetMaxOpenConns(1)
	defer db.Close()
	// The same privileges a real restore checks, so a check that passes
	// with a managed role proves the restore's statements would apply.
	if err = restorePrivileges(ctx, db, "restore_check", v.Manifest.Source.Schema); err != nil {
		return r, err
	}
	target := conn
	target.database = r.Database
	if _, _, err = runTool(ctx, t.restore, pgRestoreArgs(r.Database, filepath.Join(v.Dir, dumpFile), list), target.environment(), o.Timeout); err != nil {
		return r, refuse("restore_check", "pg_restore into the scratch database failed")
	}
	inv, err := restoredInventory(ctx, db, v)
	db.Close()
	if err != nil {
		return r, refuse("restore_check", err.Error())
	}
	r.Tables = len(inv.Tables)
	for _, tb := range inv.Tables {
		r.Rows += tb.Rows
	}
	r.Millis = time.Since(started).Milliseconds()
	return r, nil
}

func restoredInventory(ctx context.Context, db *sql.DB, v VerifiedBackup) (Inventory, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Inventory{}, errors.New("scratch database unavailable")
	}
	defer tx.Rollback()
	rows, err := readMigrations(ctx, tx, v.Manifest.Source.Schema)
	if err != nil || exactMigrations(rows) != nil || !sameMigrations(migrationState(rows), v.Manifest.Migrations) {
		return Inventory{}, errors.New("restored migrations or checksums differ from the backup")
	}
	inv, err := collectInventory(ctx, tx, v.Manifest.Source.Schema)
	if err != nil {
		return Inventory{}, errors.New("restored inventory unavailable")
	}
	if err = compareInventory(v.Inventory, inv); err != nil {
		return Inventory{}, errors.New("restored metadata differs from the backup: " + err.Error())
	}
	if err = checkRestoredArtifacts(ctx, tx, v); err != nil {
		return Inventory{}, err
	}
	return inv, nil
}

// Keep the actionable warning inside the scheduler's 300-byte reason,
// even when the restore refusal includes a long grant recommendation.
func restoreCheckResult(restore, cleanup error) error {
	if cleanup == nil {
		return restore
	}
	if restore == nil {
		return cleanup
	}
	return fmt.Errorf("%w. Restore also failed. %w", cleanup, restore)
}

// Only report recognized database conditions. Never wrap the driver's
// error, which can include object names, connection details or SQL.
func scratchCondition(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline exceeded"
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch code := state.SQLState(); code {
		case "55006", "42501", "3D000", "57014", "55P03":
			return "SQLSTATE " + code
		}
	}
	return "unavailable"
}

// dropScratch drops only the database this check created, identified by
// name and OID, and reports whether it is verifiably gone.
func dropScratch(ctx context.Context, admin *sql.DB, name string, oid uint32) error {
	failed := func(reason string) error {
		return refuse("restore_check", fmt.Sprintf("scratch cleanup unverified for %s (OID %d). Confirm identity before manual cleanup. %s", name, oid, reason))
	}
	var now uint32
	switch err := admin.QueryRowContext(ctx, `SELECT oid FROM pg_database WHERE datname=$1`, name).Scan(&now); {
	case errors.Is(err, sql.ErrNoRows):
		// A rename frees the name but keeps the restored database. Check
		// both identities below without following or dropping the new name.
	case err != nil:
		return failed("Identity lookup " + scratchCondition(err))
	case now != oid:
		return failed("Database identity changed")
	default:
		// Both restore clients have closed. Let PostgreSQL wait for departing
		// backends. FORCE can require signaling a privileged session even
		// when the managed verifier owns this database.
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			return failed("Drop " + scratchCondition(err))
		}
	}
	var exists bool
	if err := admin.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1 OR oid=$2)`, name, oid).Scan(&exists); err != nil {
		return failed("Final lookup " + scratchCondition(err))
	}
	if exists {
		return failed("Name or OID still present")
	}
	return nil
}
