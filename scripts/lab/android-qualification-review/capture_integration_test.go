//go:build integration && (darwin || linux)

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/migrations"
)

// Exercise psql, the actual inventory view and the verifier against a private
// database. Only the fixture writer can change the synthetic qualification.
func TestCaptureThroughPostgres(t *testing.T) {
	cluster := pgtestcluster.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := cluster.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg := conn.Config()
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	run := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("CREATE ROLE capture_reader LOGIN")
	run("GRANT SELECT ON nodes,node_inventory,node_qualifications TO capture_reader")
	// Build a coherent qualification for a different staged initrd.
	// The independent approval must still reject this current generation.
	approved := resourceFixture(t).Expected
	in := withResources(t, initrdFixture(t, false, strings.Repeat("c", 64)))
	c := in.Capture
	run(`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_heartbeat_at,reported_generation,qualification_epoch)
 VALUES($1,'lab-android','1',decode(repeat('ab',32),'hex'),now()-interval '1 hour',now()+interval '1 day',now(),$2,1)`, c.Node, c.Generation)
	var issued time.Time
	if err := db.QueryRowContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256)
 VALUES($1,$2,md5('request'),1,$3) RETURNING issued_at`, c.Challenge, c.Node, c.Generation).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	issued = issued.UTC()
	in.Expected.From = issued.UnixMicro()
	in.Expected.Until = issued.Add(5 * time.Minute).UnixMicro()
	approved.From, approved.Until = in.Expected.From, in.Expected.Until
	c.Receipt.StartedAt = issued.Add(time.Microsecond)
	c.Receipt.CompletedAt = issued.Add(2 * time.Microsecond)
	receipt, err := json.Marshal(c.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	digest := marshaledDigest(t, c.Receipt)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "request.json")
	req, err := json.Marshal(map[string]any{"socket": cfg.Host, "port": cfg.Port, "database": cfg.Database, "schema": "public", "user": "capture_reader", "node": c.Node})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, req, 0600); err != nil {
		t.Fatal(err)
	}
	psql, err := filepath.EvalSymlinks(filepath.Join(os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), "psql"))
	if err != nil {
		t.Fatal(err)
	}
	captureRow := func(name string, want bool) {
		t.Helper()
		dst := filepath.Join(dir, name)
		cmd := exec.CommandContext(ctx, "python3", "-IB", "../android_qualification_capture.py", "--request", path, "--psql", psql, "--capture", dst)
		stdout, err := cmd.Output()
		if !want {
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 2 || len(stdout) != 0 {
				t.Fatalf("%s expected refusal, got %v", name, err)
			}
			if _, err := os.Lstat(dst); !os.IsNotExist(err) {
				t.Fatal("unexpected capture")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			SHA string `json:"capture_sha256"`
		}
		if json.Unmarshal(stdout, &result) != nil || result.SHA != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Fatal("wrong capture digest")
		}
		// Match Python's sorted JSON without dropping extra fields or
		// rounding 64-bit values through a floating-point representation.
		review := func(pins expected) (bool, string) {
			t.Helper()
			wire, err := json.Marshal(map[string]any{"expected": pins, "capture": json.RawMessage(raw)})
			if err != nil {
				t.Fatal(err)
			}
			decoder := json.NewDecoder(bytes.NewReader(wire))
			decoder.UseNumber()
			var fields any
			if err := decoder.Decode(&fields); err != nil {
				t.Fatal(err)
			}
			sorted, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			ok := verify(bytes.NewReader(sorted), &out)
			return ok, out.String()
		}
		// Check the bindings independently on the very same captured bytes.
		profileOnly, artifactsOnly := in.Expected, in.Expected
		profileOnly.Profile = approved.Profile
		artifactsOnly.Artifacts = approved.Artifacts
		disabled, drift := in.Expected, in.Expected
		disabled.Resources = nil
		other := *in.Expected.Resources
		other.Fleet.DiskMiB++
		drift.Resources = &other
		for mismatch, pins := range map[string]expected{
			"disabled envelope": disabled, "fleet disk": drift,
			"both": approved, "profile": profileOnly, "artifacts": artifactsOnly,
		} {
			if ok, output := review(pins); ok || output != "" {
				t.Fatalf("review accepted or emitted evidence for mismatched %s", mismatch)
			}
		}
		if ok, output := review(in.Expected); !ok || output != digest+"\n" {
			t.Fatal("verifier rejected captured qualification")
		}
	}
	captureRow("pending", false)
	run(`UPDATE node_qualifications SET receipt=$1,receipt_sha256=$2,accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes'`, string(receipt), digest)
	run(`UPDATE nodes SET qualification_id=q.id,qualification_valid_until=q.valid_until FROM node_qualifications q WHERE nodes.id=q.node_id`)
	captureRow("accepted", true)
	checkCurrent := func(want bool) {
		t.Helper()
		var current bool
		if err := db.QueryRowContext(ctx, "SELECT linux_smoke_current FROM node_inventory WHERE id=$1", c.Node).Scan(&current); err != nil {
			t.Fatal(err)
		}
		if current != want {
			t.Fatalf("linux_smoke_current = %t, want %t", current, want)
		}
	}
	// Keep the accepted qualification fixed while moving only the heartbeat.
	run(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '121 seconds'`)
	checkCurrent(false)
	captureRow("stale-heartbeat", false)
	run(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour'`)
	checkCurrent(false)
	captureRow("future-heartbeat", false)
	run(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()`)
	checkCurrent(true)
	captureRow("fresh-heartbeat", true)

	// A mismatched node epoch or generation is already stale in the view.
	run(`UPDATE nodes SET qualification_epoch=2`)
	checkCurrent(false)
	captureRow("node-epoch", false)
	run(`UPDATE nodes SET qualification_epoch=1,reported_generation=repeat('e',64)`)
	checkCurrent(false)
	captureRow("node-generation", false)
	run(`UPDATE nodes SET reported_generation=$1`, c.Generation)
	checkCurrent(true)
	captureRow("restored", true)
	run(`UPDATE node_qualifications SET retired_at=clock_timestamp(),retirement_key=md5('retire')`)
	captureRow("retired", false)

	// The inventory view checks database columns but does not bind the
	// receipt's own operation and generation. Keep the view current and
	// recompute the receipt digest so the collector must check those fields.
	for _, field := range []string{"operation_id", "generation_sha256"} {
		// Each acceptance is immutable, so issue an independent challenge.
		var challenge string
		if err := db.QueryRowContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256)
 VALUES(md5($1),$2,md5('request-' || $1),1,$3) RETURNING id,issued_at`, field, c.Node, c.Generation).Scan(&challenge, &issued); err != nil {
			t.Fatal(err)
		}
		changed := c.Receipt
		changed.StartedAt = issued.UTC().Add(time.Microsecond)
		changed.CompletedAt = issued.UTC().Add(2 * time.Microsecond)
		if field == "generation_sha256" {
			changed.OperationID = challenge
			changed.GenerationSHA256 = strings.Repeat("e", 64)
		}
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		run(`UPDATE node_qualifications SET receipt=$1,receipt_sha256=$2,accepted_at=clock_timestamp(),valid_until=clock_timestamp()+interval '15 minutes' WHERE id=$3`, string(raw), marshaledDigest(t, changed), challenge)
		run(`UPDATE nodes SET qualification_id=q.id,qualification_valid_until=q.valid_until FROM node_qualifications q WHERE nodes.id=q.node_id AND q.id=$1`, challenge)
		checkCurrent(true)
		captureRow("receipt-"+field, false)
	}
}
