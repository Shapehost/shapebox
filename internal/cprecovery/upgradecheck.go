package cprecovery

import (
	"context"
	"errors"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/migrations"
)

// UpgradeCheck is the read-only pre-upgrade preflight (OPS-14/OPS-17). Run it
// from the NEW release against the installed database before starting the new
// control plane: it lists the pending migrations and, for each pending
// registered slow migration (migrations.SlowMigrations), the estimated table
// sizes and the CONCURRENTLY statements to run first. It never applies,
// creates or repairs anything, and its output holds no row data or URL.
func UpgradeCheck(ctx context.Context, cfg config.Config, timeout time.Duration) (migrations.UpgradeReport, error) {
	var r migrations.UpgradeReport
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	secret, err := config.ReadSecret(cfg.DatabaseURLFile)
	if err != nil {
		return r, refuse("preflight", "database URL must be a protected private file")
	}
	db, _, err := openDatabase(string(secret))
	clear(secret)
	if err != nil {
		return r, refuse("preflight", err.Error())
	}
	defer db.Close()
	r, err = migrations.UpgradeCheck(ctx, db)
	switch {
	case err == nil:
		return r, nil
	case errors.Is(err, migrations.ErrUnknownVersion):
		return r, refuse("migrations", "database contains a migration this release does not know (newer database)")
	case errors.Is(err, migrations.ErrDrift):
		return r, refuse("migrations", "recorded migration name or checksum differs from this release")
	default:
		// Driver errors may quote connection details; report a fixed reason.
		return r, refuse("migrations", "database unavailable or schema unreadable")
	}
}
