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

func retentionCommandFixture(t *testing.T) (rolesplittest.Fixture, string) {
	t.Helper()
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "reader.url")
	if err := os.WriteFile(file, []byte(auditReaderDSN(t, f)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return f, file
}

func TestAuditWarningOnlyPostgreSQL(t *testing.T) {
	f, file := retentionCommandFixture(t)
	ctx := t.Context()
	tx, err := f.Owner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	event := audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", "node-a").With("previous_state", "Ready")
	if err := audit.RecordAndCommit(ctx, tx, event); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, s+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	for window, want := range map[string]int64{"24h": 0, "9600h": 1} {
		var out bytes.Buffer
		err := run([]string{"audit", "check-retention", "--database-url-file", file, "--warn-within", window}, &out)
		var r audit.RetentionWarning
		if json.Unmarshal(out.Bytes(), &r) != nil || r.DueSoon != want || r.Expired != 0 || r.Future != 0 || r.Events != 1 ||
			(want == 0 && err != nil) || (want == 1 && (err == nil || commandFailure(err, io.Discard) != 1)) {
			t.Fatal("warning-only status", window, r, err)
		}
	}
}

func TestAuditCheckRetentionPostgreSQL(t *testing.T) {
	f, file := retentionCommandFixture(t)
	ctx := t.Context()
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
		decoder := json.NewDecoder(bytes.NewReader(out.Bytes()))
		decoder.DisallowUnknownFields()
		if strings.Contains(out.String(), "fixture-private") || decoder.Decode(&r) != nil || r.Chain != audit.ResultPassUnanchoredTail || r.CheckedAt.IsZero() || !r.Cutoff.Equal(r.CheckedAt.Add(-400*24*time.Hour)) {
			t.Fatal("invalid retention report")
		}
		if r.HoldStatus != "unknown" || !strings.Contains(out.String(), `"deletion_authorized":false`) ||
			r.ExpiredPrefix+r.BlockedExpired != r.Expired {
			t.Fatal("invalid retention scope or counts")
		}
		return r
	}
	candidate := func(code int, report bool, want *audit.CheckpointCandidate) {
		t.Helper()
		var out bytes.Buffer
		err := run([]string{"audit", "check-retention", "--database-url-file", file, "--checkpoint-candidate"}, &out)
		if (code == 0 && err != nil) || (code != 0 && (err == nil || commandFailure(err, io.Discard) != code)) {
			t.Fatal("unexpected candidate exit", code, err)
		}
		if !report {
			if out.Len() != 0 {
				t.Fatal("unexpected candidate output")
			}
			return
		}
		var review audit.RetentionReview
		raw := out.String()
		decoder := json.NewDecoder(bytes.NewReader(out.Bytes()))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&review) != nil || strings.Contains(raw, "fixture-private") ||
			review.HoldStatus != "unknown" || !strings.Contains(raw, `"deletion_authorized":false`) ||
			review.Chain != audit.ResultPassUnanchoredTail {
			t.Fatal("invalid review output")
		}
		if want == nil {
			if strings.Contains(raw, "checkpoint_candidate") {
				t.Fatal("invented a boundary")
			}
		} else if review.Candidate == nil || *review.Candidate != *want ||
			review.ExpiredPrefix != want.Seq || strings.Contains(raw, "first_retained_seq") != (want.FirstRetainedSeq != 0) {
			t.Fatal("incorrect checkpoint boundary")
		}
	}
	warning := func(code int, report bool, due int64, withCandidate bool) {
		t.Helper()
		var out bytes.Buffer
		args := []string{"audit", "check-retention", "--database-url-file", file, "--warn-within", "24h"}
		if withCandidate {
			args = append(args, "--checkpoint-candidate")
		}
		err := run(args, &out)
		if (code == 0 && err != nil) || (code != 0 && (err == nil || commandFailure(err, io.Discard) != code)) {
			t.Fatal("unexpected warning exit", code, err)
		}
		if !report {
			if out.Len() != 0 {
				t.Fatal("unexpected warning output")
			}
			return
		}
		var result audit.RetentionWarning
		decoder := json.NewDecoder(bytes.NewReader(out.Bytes()))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&result) != nil || strings.Contains(out.String(), "fixture-private") || result.DueSoon != due ||
			!result.WarningThrough.Equal(result.CheckedAt.Add(24*time.Hour)) || result.DeletionAuthorized || result.HoldStatus != "unknown" ||
			(result.Candidate != nil) != withCandidate || !strings.Contains(out.String(), `"due_within_window":`) {
			t.Fatal("invalid warning")
		}
	}
	warning(1, false, 0, false)
	// No writer override. Turn the disposable runtime role into an audit reader.
	check(1, false)
	candidate(1, false, nil)
	for _, s := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, s+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	if r := check(0, true); r.Events != 0 || r.Future != 0 || r.Expired != 0 {
		t.Fatal(r)
	}

	candidate(0, true, nil)
	warning(0, true, 0, false)
	// End the first page with a fresh event. The older event on the
	// next page must still count as blocked, even across a page break.
	var now time.Time
	if err := f.Owner.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	pub, installation, sign := checkpointTestSigner(t)
	var history string
	var boundary audit.CheckpointCandidate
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
		// Sign the earlier boundary, exact cut and each subsequent head.
		if row.Seq == 1 || row.Seq >= audit.PageSize-1 && i != len(ages)-1 {
			history += sign(uint64(row.Seq), hash)
		}
		switch i + 1 - audit.PageSize {
		case -1:
			warning(1, true, 0, false)
			boundary = audit.CheckpointCandidate{Seq: row.Seq, RowHash: fmt.Sprintf("%x", hash)}
			checkAgeCutReplay(t, f.Owner, file, history, installation, pub, hash, row.Seq, ageCutCase{name: "all_expired", cut: row.Seq})
			candidate(1, true, &boundary)
		case 0:
			boundary.FirstRetainedSeq = row.Seq
			checkSignedRetentionBoundary(t, file, boundary, hash)
			for _, c := range []ageCutCase{
				{name: "genesis", cut: boundary.Seq},
				{name: "retained", previous: 1, cut: boundary.Seq},
				{name: "retained_overdue", previous: 1, cut: 1, overdue: boundary.Seq - 1},
				{name: "retained_younger", previous: 1, cut: row.Seq, younger: 1},
				{name: "empty", previous: row.Seq, cut: row.Seq},
			} {
				checkAgeCutReplay(t, f.Owner, file, history, installation, pub, hash, row.Seq, c)
			}
			candidate(1, true, &boundary)
			if r := check(1, true); r.Events != audit.PageSize || r.ExpiredPrefix != audit.PageSize-1 || r.BlockedExpired != 0 || r.Future != 0 {
				t.Fatal(r)
			}
		case 1:
			checkAgeCutReplay(t, f.Owner, file, history, installation, pub, hash, row.Seq,
				ageCutCase{name: "corrected_clock", previous: 1, cut: boundary.FirstRetainedSeq, younger: 1, overdue: 1})
			candidate(1, true, &boundary)
			if r := check(1, true); r.Events != audit.PageSize+1 || r.Expired != audit.PageSize || r.BlockedExpired != 1 || r.Future != 0 {
				t.Fatal(r)
			}
		case 2:
			warning(1, true, 1, false)
			warning(1, true, 1, true)
			checkAgeCutReplay(t, f.Owner, file, history, installation, pub, hash, row.Seq,
				ageCutCase{name: "future", previous: row.Seq - 1, cut: row.Seq - 1, future: 1})
			candidate(1, true, &boundary)
			if r := check(1, true); r.Events != audit.PageSize+2 || r.Expired != audit.PageSize || r.BlockedExpired != 1 || r.Future != 1 {
				t.Fatal(r)
			}
		case 3:
			warning(4, false, 0, false)
			check(4, false)
			candidate(4, false, nil)
		}
	}
}
