//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/migrations"
)

// SEC-07: shapebox audit verify passes a clean chain, refuses a writer role
// without --allow-writer, and exits 4 with a typed failure on a tampered row.
func TestAuditVerifyCommandPostgreSQL(t *testing.T) {
	raw := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("requires disposable loopback PostgreSQL")
	}
	if !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback shapebox_test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal("open fixture database")
	}
	defer admin.Close()
	var random [12]byte
	rand.Read(random[:])
	schema := "cli_audit_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal("create owned fixture schema")
	}
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error("drop owned fixture schema failed")
		}
	}()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal("parse fixture DSN")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal("open owned fixture")
	}
	defer db.Close()
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = audit.RecordAndCommit(ctx, tx, audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", "node-"+string(rune('a'+i))).With("previous_state", "Ready")); e != nil {
			t.Fatal(e)
		}
	}
	file := filepath.Join(t.TempDir(), "db.url")
	if err = os.WriteFile(file, []byte(u.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(t.TempDir(), "receipt.json")
	verify := func(args ...string) (map[string]json.RawMessage, error) {
		var out bytes.Buffer
		e := run(append([]string{"audit", "verify", "--database-url-file", file}, args...), &out)
		var got map[string]json.RawMessage
		if out.Len() > 0 {
			if je := os.WriteFile(saved, out.Bytes(), 0600); je != nil {
				t.Fatal(je)
			}
			if je := json.Unmarshal(out.Bytes(), &got); je != nil {
				t.Fatal(je)
			}
		}
		return got, e
	}
	checkFile := func(digest string, wantExit int) {
		t.Helper()
		var out bytes.Buffer
		e := run([]string{"audit", "verify-receipt", "--receipt", saved, "--sha256", digest}, &out)
		if wantExit == 0 && e != nil || wantExit != 0 && (e == nil || commandFailure(e, io.Discard) != wantExit) {
			t.Fatal("offline result", wantExit, e)
		}
		raw, err := os.ReadFile(saved)
		if err != nil || wantExit == 1 && out.Len() != 0 || wantExit != 1 && !bytes.Equal(raw, out.Bytes()) {
			t.Fatal("offline receipt output", err)
		}
	}
	if _, e := verify(); e == nil || !strings.Contains(e.Error(), "--allow-writer") || commandFailure(e, io.Discard) != 1 {
		t.Fatal("writer role accepted", e)
	}
	got, e := verify("--allow-writer")
	if e != nil {
		t.Fatal(e)
	}
	var receipt audit.Receipt
	if e = json.Unmarshal(got["receipt"], &receipt); e != nil || receipt.Result != audit.ResultPassUnanchoredTail || receipt.Events != 3 || !receipt.WriterRole || receipt.MAC != "unchecked" {
		t.Fatalf("%s %v", got["receipt"], e)
	}
	digest, _ := audit.Digest(receipt)
	if string(got["receipt_sha256"]) != `"`+digest+`"` {
		t.Fatal("receipt digest", string(got["receipt_sha256"]))
	}
	checkFile(digest, 0)
	conn, e := db.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	for _, stmt := range []string{`SET session_replication_role = replica`, `UPDATE audit_events SET actor_id='intruder' WHERE seq=2`} {
		if _, e = conn.ExecContext(ctx, stmt); e != nil {
			t.Fatal(e)
		}
	}
	got, e = verify("--allow-writer")
	if e == nil || commandFailure(e, io.Discard) != 4 {
		t.Fatal("tampered chain passed", e)
	}
	if e = json.Unmarshal(got["receipt"], &receipt); e != nil || receipt.Result != audit.ResultFail || receipt.Failure == nil || receipt.Failure.Seq != 2 || receipt.Failure.Kind != audit.KindHashMismatch {
		t.Fatalf("%s %v", got["receipt"], e)
	}
	checkFile(digest, 1)
	failedDigest, _ := audit.Digest(receipt)
	checkFile(failedDigest, 4)
	if _, e = verify("--allow-writer", "--from-seq", "99"); e == nil || !strings.Contains(e.Error(), "beyond the audit chain head") || commandFailure(e, io.Discard) != 1 {
		t.Fatal("from-seq past the head", e)
	}
	if _, e = verify("--allow-writer", "--from-seq", "0"); e == nil || commandFailure(e, io.Discard) != 1 {
		t.Fatal("bad flags", e)
	}
}
