package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/diagnostics"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

const diagnosticsUsage = "usage: shapebox diagnostics --config FILE [--operations 0..200] [--offline | --require-reads]"

// controlPlaneBundle never holds raw errors, DSNs, request payloads, project
// or user identifiers; database problems are reported as fixed categories.
type controlPlaneBundle struct {
	diagnostics.Header
	Kernel           map[string]string             `json:"kernel"`
	Config           any                           `json:"config"`
	Database         databaseDiagnostics           `json:"database"`
	Release          releaseDiagnostics            `json:"release"`
	Aggregates       *machines.ObservabilityCounts `json:"aggregates"`
	RecentOperations []machines.OperationSummary   `json:"recent_operations"`
	Excluded         []string                      `json:"excluded"`
}

type databaseDiagnostics struct {
	Status        string `json:"status"`
	Schema        string `json:"schema"`
	ServerVersion string `json:"server_version"`
	// Connection and ledger checks alone cannot confirm the individual reads.
	SecurityFloorRead    string `json:"security_floor_read"`
	AggregatesRead       string `json:"aggregates_read"`
	RecentOperationsRead string `json:"recent_operations_read"`
}

// releaseDiagnostics shows both REL-05 epochs (A3): the security epoch compiled
// into this shapebox, and the control plane's floor, null when the database is not
// read or its schema is not current.
type releaseDiagnostics struct {
	SecurityEpoch int  `json:"security_epoch"`
	SecurityFloor *int `json:"security_floor"`
}

var bundleExclusions = []string{
	"secrets, keys, tokens and database credentials",
	"configuration paths, origins and identities not on the allow-list",
	"operation requests, observed state, idempotency keys and project/user identifiers",
	"node identifiers, machine identifiers and guest content",
}

func diagnosticsCommand(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "preview-origins" {
		return previewOriginsCommand(args[1:], out)
	}
	flags := flag.NewFlagSet("diagnostics", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "control-plane configuration")
	limit := flags.Int("operations", 50, "recent operation summaries (0..200)")
	offline := flags.Bool("offline", false, "do not contact PostgreSQL")
	requireReads := flags.Bool("require-reads", false, "fail after writing the bundle if a requested database read is unavailable")
	if flags.Parse(args) != nil || (*offline && *requireReads) || flags.NArg() != 0 || *path == "" || *limit < 0 || *limit > 200 {
		return errors.New(diagnosticsUsage)
	}
	c, err := config.Load(*path)
	if err != nil {
		return config.RedactLoadError(err, "invalid control-plane configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var db *sql.DB
	status := "skipped"
	if !*offline {
		db, status = openDiagnosticsDatabase(ctx, c)
		if db != nil {
			defer db.Close()
		}
	}
	bundle := buildControlPlaneBundle(ctx, c, db, status, *limit, time.Now(), "/proc/sys")
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bundle); err != nil {
		return err
	}
	if *requireReads && !bundle.Database.readsComplete(*limit) {
		return errors.New("incomplete database diagnostics; check the database section of the bundle")
	}
	return nil
}

// An empty result and an unavailable read have the same legacy JSON payload.
func (d databaseDiagnostics) readsComplete(limit int) bool {
	recent := "ok"
	if limit == 0 {
		recent = "disabled"
	}
	return d.Status == "reachable" && d.Schema == "current" &&
		d.ServerVersion != "" && d.ServerVersion != "unknown" &&
		d.SecurityFloorRead == "ok" && d.AggregatesRead == "ok" && d.RecentOperationsRead == recent
}

// openDiagnosticsDatabase is read-only: it never migrates or repairs.
func openDiagnosticsDatabase(ctx context.Context, c config.Config) (*sql.DB, string) {
	secret, err := config.ReadSecret(c.DatabaseURLFile)
	if err != nil {
		return nil, "credential_unreadable"
	}
	defer clear(secret)
	db, err := sql.Open("pgx", strings.TrimSpace(string(secret)))
	if err != nil {
		return nil, "configuration_invalid"
	}
	db.SetMaxOpenConns(2)
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, "unavailable"
	}
	return db, "reachable"
}

func buildControlPlaneBundle(ctx context.Context, c config.Config, db *sql.DB, status string, limit int, now time.Time, sysctlRoot string) controlPlaneBundle {
	b := controlPlaneBundle{
		Header: diagnostics.NewHeader("control-plane", now),
		Kernel: diagnostics.KernelSettings(sysctlRoot),
		Config: diagnostics.Redact(c, diagnostics.ControlPlaneConfigAllow),
		Database: databaseDiagnostics{
			Status: status, Schema: "unknown", ServerVersion: "unknown",
			SecurityFloorRead: "not_run", AggregatesRead: "not_run", RecentOperationsRead: "not_run",
		},
		Release:          releaseDiagnostics{SecurityEpoch: securityepoch.Current},
		RecentOperations: []machines.OperationSummary{},
		Excluded:         bundleExclusions,
	}
	if limit == 0 {
		b.Database.RecentOperationsRead = "disabled"
	}
	if db == nil {
		return b
	}
	var version string
	if db.QueryRowContext(ctx, `SHOW server_version`).Scan(&version) == nil {
		b.Database.ServerVersion = diagnostics.BoundedVersion(version)
	}
	switch err := migrations.Verify(ctx, db); {
	case err == nil:
		b.Database.Schema = "current"
	case errors.Is(err, migrations.ErrMissingVersion):
		b.Database.Schema = "incomplete"
	case errors.Is(err, migrations.ErrDrift):
		b.Database.Schema = "drift"
	}
	if b.Database.Schema != "current" {
		// Aggregate queries assume the current schema.
		return b
	}
	if floor, err := migrations.ReadSecurityFloor(ctx, db); err == nil {
		b.Release.SecurityFloor = &floor.Floor
		b.Database.SecurityFloorRead = "ok"
	} else {
		b.Database.SecurityFloorRead = "failed"
	}
	store := machines.NewStore(db)
	if counts, err := store.ObservabilitySnapshot(ctx); err == nil {
		b.Aggregates = &counts
		b.Database.AggregatesRead = "ok"
	} else {
		b.Database.AggregatesRead = "failed"
	}
	if limit > 0 {
		if recent, err := store.RecentOperations(ctx, limit); err == nil {
			b.RecentOperations = recent
			b.Database.RecentOperationsRead = "ok"
		} else {
			b.Database.RecentOperationsRead = "failed"
		}
	}
	return b
}
