//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

func TestAuditReviewRestoredSourcePostgreSQL(t *testing.T) {
	if raw := os.Getenv("SHAPEBOX_TEST_DATABASE_URL"); raw != "" && !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback shapebox_test database")
	}
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}

	// The backup ends at 3. Materialize row 4 only for the final test:
	// even a correctly signed continuation invalidates a pre-append review.
	prev := make([]byte, 32)
	var fourth audit.Row
	insert := func(row audit.Row) {
		t.Helper()
		if _, err := f.Owner.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,
 auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,
 operation_id,request_id,details,prev_hash,row_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,'','',false,$8,$9,'','',$10,$11,'','','{}',$12,$13)`,
			row.Seq, row.EventID, row.Schema, row.OccurredAt, row.ActorKind, row.ActorID, row.AuthnMethod, row.Action, row.Outcome, row.TargetKind, row.TargetID, row.PrevHash, row.RowHash); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Owner.ExecContext(ctx, "UPDATE audit_chain_head SET seq=$1,row_hash=$2", row.Seq, row.RowHash); err != nil {
			t.Fatal(err)
		}
	}
	for i, days := range []int{401, 399, 401, 1} {
		row := audit.Row{Seq: int64(i + 1), EventID: fmt.Sprintf("%032x", i+1), Schema: audit.Schema,
			OccurredAt: now.Add(-time.Duration(days) * 24 * time.Hour), ActorKind: "user", ActorID: "fixture-private",
			AuthnMethod: "session", Action: "node.revoke", Outcome: "succeeded", TargetKind: "node", TargetID: "fixture-private", Details: []byte("{}"), PrevHash: prev}
		row.RowHash = audit.Hash(row, prev)
		if row.Seq == 4 {
			fourth = row
			break
		}
		insert(row)
		prev = row.RowHash
	}

	pub, installation, sign := checkpointTestSigner(t)
	backup := sign(3, prev)
	next := sign(4, fourth.RowHash)
	last := sign(6, bytes.Repeat([]byte{6}, 32))
	history := backup + next + last
	dir := t.TempDir()
	url, source, anchor := filepath.Join(dir, "db.url"), filepath.Join(dir, "history.ndjson"), filepath.Join(dir, "backup.ndjson")
	write := func(path, value string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	}
	write(url, auditReaderDSN(t, f)+"\n")
	args := func(chain, checkpoint string) []string {
		t.Helper()
		return []string{"audit", "review-restored-source", "--database-url-file", url,
			"--installation-id", hex.EncodeToString(installation[:]), "--public-key", hex.EncodeToString(pub),
			"--checkpoints", source, "--sha256", write(source, chain),
			"--backup-checkpoint", anchor, "--backup-sha256", write(anchor, checkpoint)}
	}
	refuse := func(label string, argv []string, verification bool) error {
		t.Helper()
		var out bytes.Buffer
		err := run(argv, &out)
		if err == nil || out.Len() != 0 || errors.Is(err, errAuditVerifyFailed) != verification {
			t.Fatalf("%s: expected refusal without source or retention evidence, got %v (%d output bytes)", label, err, out.Len())
		}
		return err
	}
	if err := refuse("writer", args(history, backup), false); !strings.Contains(err.Error(), "read-only") {
		t.Fatal("expected writer refusal", err)
	}
	for _, stmt := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, stmt+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := run(args(history, backup), &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Result       string `json:"result"`
		Installation string `json:"installation_id"`
		Key          string `json:"initial_key_id"`
		History      string `json:"checkpoints_sha256"`
		Backup       string `json:"backup_sha256"`
		MAC          *bool  `json:"mac_checked"`
		Seq          int64  `json:"backup_seq"`
		Lost         struct {
			Count int   `json:"count"`
			First int64 `json:"first_seq"`
			Last  int64 `json:"last_seq"`
		} `json:"lost_with_source"`
		Retention audit.RetentionReport `json:"retention"`
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&report); err != nil || dec.Decode(new(any)) != io.EOF || strings.Contains(out.String(), "fixture-private") {
		t.Fatal("invalid or unredacted restored-source output", err)
	}
	if report.Result != audit.ResultPass || report.Installation != hex.EncodeToString(installation[:]) || report.Key != fmt.Sprintf("%x", sha256.Sum256(pub)) ||
		report.History != fmt.Sprintf("%x", sha256.Sum256([]byte(history))) || report.Backup != fmt.Sprintf("%x", sha256.Sum256([]byte(backup))) ||
		report.MAC == nil || *report.MAC || report.Seq != 3 || report.Lost.Count != 2 || report.Lost.First != 4 || report.Lost.Last != 6 {
		t.Fatal("incorrect independent pins or lost checkpoint count")
	}
	r := report.Retention
	if r.Chain != audit.ResultPassUnanchoredTail || r.Events != 3 || r.Expired != 2 || r.ExpiredPrefix != 1 || r.BlockedExpired != 1 || r.Future != 0 ||
		r.CheckedAt.Before(now) || !r.Cutoff.Equal(r.CheckedAt.Add(-400*24*time.Hour)) || r.HoldStatus != "unknown" || r.DeletionAuthorized || !strings.Contains(out.String(), `"deletion_authorized":false`) {
		t.Fatal("incorrect retention evidence", r)
	}

	refuse("conflicting signed backup", args(history, sign(3, bytes.Repeat([]byte{9}, 32))), true)
	// Preserve the line shape and re-pin its exact bytes. Only the external
	// signature check can detect this damaged post-backup checkpoint.
	damaged := []byte(last)
	i := bytes.Index(damaged, []byte(`"signature":"`))
	if i < 0 {
		t.Fatal("missing fixture signature")
	}
	i += len(`"signature":"`)
	if damaged[i] == '0' {
		damaged[i] = '1'
	} else {
		damaged[i] = '0'
	}
	refuse("later signature", args(backup+next+string(damaged), backup), true)
	for _, name := range []string{"--sha256", "--backup-sha256"} {
		argv := args(history, backup)
		for i, flag := range argv {
			if flag == name {
				argv[i+1] = strings.Repeat("a", 64)
			}
		}
		refuse(name, argv, false)
	}
	insert(fourth)
	refuse("extra signed event", args(history, backup), true)
}
