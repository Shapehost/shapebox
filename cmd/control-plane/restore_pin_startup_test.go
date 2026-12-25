package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func TestRunRejectsSubstitutedRestoreReceiptBeforeDatabaseDial(t *testing.T) {
	// Exercise run's actual config, receipt and database startup sequence.
	// Stop pgx at its first dial without opening a socket or retrying.
	t.Setenv(telemetry.LogFormatEnv, "default")
	pg, err := pgx.ParseConfig("host=/unused user=test password=test dbname=test sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	pg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, &pgconn.PgError{Code: "28000"}
	}
	dsn := stdlib.RegisterConnConfig(pg)
	defer stdlib.UnregisterConnConfig(dsn)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "control-plane.json")
	cfg := config.Config{
		Listen: "127.0.0.1:18443", ExternalOrigin: "http://127.0.0.1:18443", DevLoopback: true,
		DatabaseURLFile: filepath.Join(dir, "database.url"), RecoveryReceiptFile: filepath.Join(dir, "restore.json"),
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	write(cfg.DatabaseURLFile, []byte(dsn))
	receipt := cprecovery.Receipt{
		Format: "agents-cloud-control-plane-restore-receipt-v1", Mode: cprecovery.ModeTakeover, Completed: true,
		SourceOrigin: "https://source.example", TargetOrigin: cfg.ExternalOrigin, Schema: "cp",
		SourceSnapshotAt: time.Unix(100, 0).UTC(), RestoredAt: time.Unix(200, 0).UTC(),
		BackupManifestSHA256: digest([]byte("original")), AttestationSHA256: digest([]byte("attestation")),
		Migrations: cprecovery.MigrationSummary{Version: 1, PlanSHA256: digest([]byte("plan"))},
		Artifacts:  &cprecovery.ArtifactVerification{}, Fencing: &cprecovery.FencingResult{},
	}
	oldArgs, oldFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = oldArgs, oldFlags }()
	os.Args = []string{"control-plane", "--config", cfgPath}
	check := func(stage, want string, wantDials int32) {
		t.Helper()
		flag.CommandLine = flag.NewFlagSet("control-plane", flag.ContinueOnError)
		dials.Store(0)
		err := run()
		if err == nil || err.Error() != want || dials.Load() != wantDials {
			t.Fatalf("%s: run() = %v, dials = %d, want %q and %d dials", stage, err, dials.Load(), want, wantDials)
		}
	}
	original := marshal(receipt)
	cfg.RecoveryReceiptSHA256 = digest(original)
	write(cfgPath, marshal(cfg))
	const receiptError = "restored installation receipt is missing, incomplete or does not match configuration"
	check("missing", receiptError, 0)
	write(cfg.RecoveryReceiptFile, original)
	check("original", "database initialization failed", 1)

	receipt.BackupManifestSHA256 = digest([]byte("substitute"))
	substitute := marshal(receipt)
	replacement := filepath.Join(dir, "replacement.json")
	write(replacement, substitute)
	if err := os.Rename(replacement, cfg.RecoveryReceiptFile); err != nil {
		t.Fatal(err)
	}
	check("substitution", receiptError, 0)

	// Changing only the pin proves that the replacement itself is valid.
	cfg.RecoveryReceiptSHA256 = digest(substitute)
	write(cfgPath, marshal(cfg))
	check("substitute with matching pin", "database initialization failed", 1)
}
