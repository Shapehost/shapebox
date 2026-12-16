//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

func auditReaderDSN(t *testing.T, f rolesplittest.Fixture) string {
	t.Helper()
	if f.RuntimeURL != "" {
		return f.RuntimeURL
	}
	// Keyword-form DSNs lack a URL. The CLI runs in this test process.
	name := stdlib.RegisterConnConfig(f.RuntimeConfig())
	t.Cleanup(func() { stdlib.UnregisterConnConfig(name) })
	return name
}

func checkSignedRetentionBoundary(t *testing.T, database string, boundary audit.CheckpointCandidate, head []byte) {
	t.Helper()
	pub, installation, sign := checkpointTestSigner(t)
	digest, err := hex.DecodeString(boundary.RowHash)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "checkpoints.ndjson")
	for _, exact := range []bool{false, true} {
		raw := sign(uint64(boundary.FirstRetainedSeq), head)
		if exact {
			raw = sign(uint64(boundary.Seq), digest) + raw
		}
		if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		args := []string{"audit", "verify-checkpoints", "--database-url-file", database,
			"--installation-id", hex.EncodeToString(installation[:]), "--public-key", hex.EncodeToString(pub),
			"--checkpoints", input, "--sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))}
		err := run(append(args, "--retention-boundary"), &out)
		var got checkpointReport
		if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got.Result != audit.ResultPass ||
			got.Retention == nil || got.Retention.Candidate == nil || *got.Retention.Candidate != boundary ||
			got.Retention.ExactBoundary != exact || got.Retention.DeletionAuthorized || got.Retention.HoldStatus != "unknown" {
			t.Fatal("incorrect signed retention boundary", exact, err)
		}
		// Keep the full database intact while rehearsing a second cut.
		// The signed head is the first younger event after the expired prefix.
		for _, pair := range [][2]int64{{boundary.Seq, boundary.Seq}, {boundary.Seq, boundary.FirstRetainedSeq}, {boundary.FirstRetainedSeq, boundary.FirstRetainedSeq}} {
			previous, proposed := pair[0], pair[1]
			out.Reset()
			err = run(append(args, fmt.Sprintf("--previous-boundary=%d", previous), fmt.Sprintf("--proposed-cut=%d", proposed)), &out)
			var report checkpointReport
			if json.Unmarshal(out.Bytes(), &report) != nil || report.Retention != nil || report.MACChecked || bytes.Contains(out.Bytes(), []byte("fixture-private")) {
				t.Fatal("invalid retained cut output")
			}
			if !exact && previous == boundary.Seq {
				if err == nil || commandFailure(err, io.Discard) != 4 || report.Result != audit.ResultFail || report.Failure == nil ||
					report.Failure.Seq != previous || report.Failure.Kind != "anchor_mismatch" ||
					report.ProposedCut != nil || report.LastSignedSeq != nil || report.UnsignedEvents != nil {
					t.Fatal("missing previous signature did not fail closed")
				}
				continue
			}
			cut := report.ProposedCut
			if err != nil || report.Result != audit.ResultPass || report.LastSignedSeq == nil || *report.LastSignedSeq != boundary.FirstRetainedSeq ||
				report.UnsignedEvents == nil || *report.UnsignedEvents != 0 || cut == nil || cut.PreviousBoundary != previous ||
				cut.Boundary != proposed || cut.Events != boundary.FirstRetainedSeq-previous || cut.Expired != 0 ||
				cut.WouldRemoveYounger != proposed-previous || cut.WouldKeepExpired != 0 || cut.DeletionAuthorized || cut.HoldStatus != "unknown" {
				t.Fatal("incorrect retained cut report", previous, proposed, err)
			}
		}
		for _, seq := range []int64{0, boundary.Seq, boundary.FirstRetainedSeq} {
			out.Reset()
			err = run(append(args, fmt.Sprintf("--proposed-cut=%d", seq)), &out)
			var report checkpointReport
			if json.Unmarshal(out.Bytes(), &report) != nil || report.Retention != nil {
				t.Fatal("unexpected cut output")
			}
			if seq == boundary.Seq && !exact {
				if err == nil || report.Result != audit.ResultFail || report.ProposedCut != nil || report.LastSignedSeq != nil {
					t.Fatal("unsigned cut accepted")
				}
				continue
			}
			cut := report.ProposedCut
			if err != nil || report.Result != audit.ResultPass || report.LastSignedSeq == nil || *report.LastSignedSeq != boundary.FirstRetainedSeq || report.UnsignedEvents == nil || *report.UnsignedEvents != 0 ||
				cut == nil || cut.Boundary != seq || cut.Events != boundary.FirstRetainedSeq || cut.WouldRemoveYounger != max(0, seq-boundary.Seq) || cut.WouldKeepExpired != max(0, boundary.Seq-seq) || cut.DeletionAuthorized || cut.HoldStatus != "unknown" {
				t.Fatal("incorrect cut report", seq, err)
			}
		}
	}
}

func TestAuditVerifyCheckpointsPostgreSQL(t *testing.T) {
	if raw := os.Getenv("SHAPEBOX_TEST_DATABASE_URL"); raw != "" && !guardedRecoveryTestDSN(raw) {
		t.Fatal("requires effective loopback shapebox_test database")
	}
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	url, input := filepath.Join(dir, "db.url"), filepath.Join(dir, "checkpoints.ndjson")
	if err := os.WriteFile(url, []byte(auditReaderDSN(t, f)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	add := func(target string) []byte {
		t.Helper()
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		event := audit.Admin("fixture-private", "node.revoke", audit.OutcomeSucceeded).Target("", target).With("previous_state", "Ready")
		if err := audit.RecordAndCommit(ctx, tx, event); err != nil {
			t.Fatal(err)
		}
		var digest []byte
		if err := f.Owner.QueryRowContext(ctx, "SELECT row_hash FROM audit_chain_head").Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}

	pub, installation, sign := checkpointTestSigner(t)
	keyID := sha256.Sum256(pub)
	includeBoundary := false
	check := func(raw string, code int, result string, last, tail int64, failure *audit.Failure, options ...string) {
		t.Helper()
		if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(raw))
		var out bytes.Buffer
		args := []string{"audit", "verify-checkpoints", "--database-url-file", url,
			"--installation-id", hex.EncodeToString(installation[:]), "--public-key", hex.EncodeToString(pub),
			"--checkpoints", input, "--sha256", hex.EncodeToString(digest[:])}
		if includeBoundary {
			args = append(args, "--retention-boundary")
		}
		err := run(append(args, options...), &out)
		if code == 0 && err != nil || code != 0 && (err == nil || commandFailure(err, io.Discard) != code) {
			t.Fatalf("expected exit %d, got %v", code, err)
		}
		if code == 1 {
			if err.Error() != "checkpoint verification requires a read-only audit role" {
				t.Fatal("unexpected refusal", err)
			}
			if out.Len() != 0 {
				t.Fatal("writer refusal printed a report")
			}
			return
		}
		var got struct {
			Result  string         `json:"result"`
			Last    *int64         `json:"last_signed_seq"`
			Tail    *int64         `json:"unsigned_events"`
			MAC     *bool          `json:"mac_checked"`
			Failure *audit.Failure `json:"failure"`
		}
		if json.Unmarshal(out.Bytes(), &got) != nil || got.Result != result || got.MAC == nil || *got.MAC || bytes.Contains(out.Bytes(), []byte("fixture-private")) {
			t.Fatal("invalid checkpoint report or private actor disclosed")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(out.Bytes(), &fields) != nil {
			t.Fatal("invalid report")
		}
		if includeBoundary && failure == nil {
			var retention struct {
				Events     int64           `json:"events"`
				Exact      *bool           `json:"exact_boundary"`
				Authorized *bool           `json:"deletion_authorized"`
				Hold       string          `json:"hold_status"`
				Candidate  json.RawMessage `json:"checkpoint_candidate"`
			}
			if json.Unmarshal(fields["retention"], &retention) != nil || retention.Events != last+tail ||
				retention.Exact == nil || *retention.Exact || retention.Authorized == nil || *retention.Authorized ||
				retention.Hold != "unknown" || retention.Candidate != nil {
				t.Fatal("incorrect retention review for unexpired events")
			}
		} else if fields["retention"] != nil {
			t.Fatal("unexpected retention report")
		}
		for name, value := range map[string][32]byte{"installation_id": installation, "initial_key_id": keyID, "checkpoints_sha256": digest} {
			if string(fields[name]) != fmt.Sprintf("\"%x\"", value) {
				t.Fatalf("incorrect %s", name)
			}
		}
		if failure != nil {
			if fields["last_signed_seq"] != nil || fields["unsigned_events"] != nil || fields["proposed_cut"] != nil {
				t.Fatal("reported coverage on failure")
			}
			if got.Last != nil || got.Tail != nil || got.Failure == nil || *got.Failure != *failure {
				t.Fatalf("expected failure %+v, got %+v", failure, got.Failure)
			}
		} else if got.Failure != nil || got.Last == nil || *got.Last != last || got.Tail == nil || *got.Tail != tail {
			t.Fatalf("expected signed coverage through %d with %d unsigned events", last, tail)
		}
	}

	first := sign(1, add("node-a"))
	check(first, 1, "", 0, 0, nil)
	check(first, 1, "", 0, 0, nil, "--previous-boundary=1", "--proposed-cut=1")
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, q+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	check(first, 0, audit.ResultPass, 1, 0, nil)
	// The signed predecessor is two events ahead. Report the first
	// missing sequence, even though no rows follow the requested cut.
	ahead := sha256.Sum256([]byte("later signed head"))
	check(first+sign(3, ahead[:]), 4, audit.ResultFail, 0, 0, &audit.Failure{Seq: 2, Kind: audit.KindHeadMismatch}, "--previous-boundary=3", "--proposed-cut=3")
	second := add("node-b")
	// The signed predecessor alone cannot cover the new unsigned head.
	check(first, 4, audit.ResultFail, 0, 0, &audit.Failure{Seq: 2, Kind: "anchor_mismatch"}, "--previous-boundary=1", "--proposed-cut=1")
	check(first, 0, audit.ResultPassUnanchoredTail, 1, 1, nil)
	check(first+sign(2, second), 0, audit.ResultPass, 2, 0, nil)
	includeBoundary = true
	check(first, 0, audit.ResultPassUnanchoredTail, 1, 1, nil)
	check(first+sign(2, second), 0, audit.ResultPass, 2, 0, nil)
	// A valid signature for a different history must fail at the signed row.
	second[0] ^= 1
	check(first+sign(2, second), 4, audit.ResultFail, 0, 0, &audit.Failure{Seq: 2, Kind: "anchor_mismatch"})
}
