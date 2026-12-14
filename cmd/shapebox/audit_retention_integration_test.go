//go:build integration

package main

import (
	"bytes"
	"encoding/json"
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

func TestAuditCheckRetentionPostgreSQL(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "reader.url")
	if err := os.WriteFile(file, []byte(f.RuntimeURL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(code int, report bool) audit.RetentionReport {
		t.Helper()
		var out bytes.Buffer
		err := run([]string{"audit", "check-retention", "--database-url-file", file}, &out)
		if (code == 0 && err != nil) || (code != 0 && (err == nil || commandFailure(err, io.Discard) != code)) {
			t.Fatal("unexpected exit", code, err)
		}
		var r audit.RetentionReport
		if !report {
			if out.Len() != 0 {
				t.Fatal("unexpected report")
			}
			return r
		}
		if json.Unmarshal(out.Bytes(), &r) != nil || strings.Contains(out.String(), "fixture-private") || r.Chain != audit.ResultPassUnanchoredTail || r.CheckedAt.IsZero() || !r.Cutoff.Equal(r.CheckedAt.Add(-400*24*time.Hour)) {
			t.Fatal("invalid retention report")
		}
		if r.HoldStatus != "unknown" || !strings.Contains(out.String(), `"deletion_authorized":false`) ||
			r.ExpiredPrefix+r.BlockedExpired != r.Expired {
			t.Fatal("invalid retention scope or counts")
		}
		return r
	}
	// No writer override. Turn the disposable runtime role into an audit reader.
	check(1, false)
	for _, s := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, s+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	if r := check(0, true); r.Events != 0 || r.Future != 0 || r.Expired != 0 {
		t.Fatal(r)
	}

	// End the first page with a fresh event. The older event on the
	// next page must still count as blocked, even across a page break.
	var now time.Time
	if err := f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	prev := make([]byte, 32)
	ages := make([]int, audit.PageSize-1)
	for i := range ages {
		ages[i] = 401
	}
	ages = append(ages, 399, 401, -1, 1)
	for i, age := range ages {
		row := audit.Row{Seq: int64(i + 1), EventID: fmt.Sprintf("%032x", i+1), Schema: audit.Schema, OccurredAt: now.Add(-time.Duration(age) * 24 * time.Hour),
			ActorKind: "user", ActorID: "fixture-private", AuthnMethod: "session", Action: "node.revoke", Outcome: "succeeded", TargetKind: "node", TargetID: "fixture-private", Details: []byte("{}")}
		hash := audit.Hash(row, prev)
		if i == len(ages)-1 {
			hash[0] ^= 1
		}
		if _, err := f.Owner.ExecContext(ctx, `INSERT INTO audit_events(seq,event_id,schema,occurred_at,actor_kind,actor_id,authn_method,
 auth_session_id,node_cert_fingerprint,platform_admin,action,outcome,reason_code,project_id,target_kind,target_id,
 operation_id,request_id,details,prev_hash,row_hash) VALUES ($1,$2,$3,$4,$5,$6,$7,'','',false,$8,$9,'','',$10,$11,'','','{}',$12,$13)`,
			row.Seq, row.EventID, row.Schema, row.OccurredAt, row.ActorKind, row.ActorID, row.AuthnMethod, row.Action, row.Outcome, row.TargetKind, row.TargetID, prev, hash); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Owner.ExecContext(ctx, "UPDATE audit_chain_head SET seq=$1,row_hash=$2", row.Seq, hash); err != nil {
			t.Fatal(err)
		}
		prev = hash
		switch i + 1 - audit.PageSize {
		case 0:
			if r := check(1, true); r.Events != audit.PageSize || r.ExpiredPrefix != audit.PageSize-1 || r.BlockedExpired != 0 || r.Future != 0 {
				t.Fatal(r)
			}
		case 1:
			if r := check(1, true); r.Events != audit.PageSize+1 || r.Expired != audit.PageSize || r.BlockedExpired != 1 || r.Future != 0 {
				t.Fatal(r)
			}
		case 2:
			if r := check(1, true); r.Events != audit.PageSize+2 || r.Expired != audit.PageSize || r.BlockedExpired != 1 || r.Future != 1 {
				t.Fatal(r)
			}
		case 3:
			check(4, false)
		}
	}
}
