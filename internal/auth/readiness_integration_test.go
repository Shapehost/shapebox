//go:build integration

package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// OPS-07: a primary whose role or database defaults transactions to read-only
// (default_transaction_read_only=on) accepts connections and is not in
// recovery, yet refuses every mutation. Ready must report it not ready. The
// startup parameter below sets the same GUC default that ALTER ROLE/DATABASE
// ... SET default_transaction_read_only=on applies at session start, without
// changing cluster-wide role or database state shared with other tests.
func TestReadyRefusesReadOnlyDefaultTransactions(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid DB configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ready := func(t *testing.T, params map[string]string) error {
		t.Helper()
		cfg := base.Copy()
		for k, v := range params {
			cfg.RuntimeParams[k] = v
		}
		db := stdlib.OpenDB(*cfg)
		defer db.Close()
		return NewService(db).Ready(ctx)
	}
	if err := ready(t, nil); err != nil {
		t.Fatal("writable primary reported not ready", err)
	}
	if err := ready(t, map[string]string{"default_transaction_read_only": "off"}); err != nil {
		t.Fatal("explicitly writable session reported not ready", err)
	}
	if err := ready(t, map[string]string{"default_transaction_read_only": "on"}); !errors.Is(err, ErrNotReady) {
		t.Fatal("read-only default transactions reported ready", err)
	}
	// The probe must observe the session default, not merely the server's
	// recovery state: confirm the read-only session really refuses writes.
	cfg := base.Copy()
	cfg.RuntimeParams["default_transaction_read_only"] = "on"
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	if _, err := db.ExecContext(ctx, `CREATE TEMP TABLE ops07_probe(x int)`); err == nil {
		t.Fatal("fixture session accepted a write; read-only default not applied")
	}
	if NewService(nil).Ready(ctx) == nil {
		t.Fatal("nil database reported ready")
	}
}
