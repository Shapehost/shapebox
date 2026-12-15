package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
)

func TestRunRejectsSubstitutedReceiptBeforeDatabaseWait(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control-plane.json")
	cfg := config.Config{
		DevLoopback: true, Listen: "127.0.0.1:18443", ExternalOrigin: "http://127.0.0.1:18443",
		DatabaseURLFile: filepath.Join(dir, "db.url"), RecoveryReceiptFile: filepath.Join(dir, "receipt.json"),
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg.DatabaseURLFile, []byte("postgres://u@/db?host="+dir+"&sslmode=disable"))
	r := cprecovery.Receipt{
		Format: "agents-cloud-control-plane-restore-receipt-v1", Mode: cprecovery.ModeFenced, Completed: true,
		SourceOrigin: "https://source.example", TargetOrigin: cfg.ExternalOrigin, Schema: "cp",
		SourceSnapshotAt: time.Unix(100, 0).UTC(), RestoredAt: time.Unix(200, 0).UTC(),
		BackupManifestSHA256: strings.Repeat("a", 64),
		Migrations:           cprecovery.MigrationSummary{Version: 1, PlanSHA256: strings.Repeat("b", 64)},
		Artifacts:            &cprecovery.ArtifactVerification{}, Fencing: &cprecovery.FencingResult{},
	}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cfg.RecoveryReceiptSHA256 = fmt.Sprintf("%x", sha256.Sum256(marshal(r)))
	write(path, marshal(cfg))
	r.RestoredAt = r.RestoredAt.Add(-time.Second)
	write(cfg.RecoveryReceiptFile, marshal(r))
	legacy := cfg
	legacy.RecoveryReceiptSHA256 = ""
	if _, err := cprecovery.LoadConfiguredReceipt(legacy); err != nil {
		t.Fatal("replacement must pass legacy checks", err)
	}
	oldArgs, oldFlags, oldBudget := os.Args, flag.CommandLine, databaseReadyBudget
	defer func() { os.Args, flag.CommandLine, databaseReadyBudget = oldArgs, oldFlags, oldBudget }()
	os.Args = []string{"control-plane", "--config", path}
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	databaseReadyBudget = 100 * time.Millisecond
	if err := run(); err == nil || err.Error() != "restored installation receipt is missing, incomplete or does not match configuration" {
		t.Fatalf("run() = %v", err)
	}
}
