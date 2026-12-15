//go:build integration

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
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

func checkpointTestSigner(t *testing.T) (ed25519.PublicKey, [32]byte, func(uint64, []byte) string) {
	t.Helper()
	// Encode the signed fields independently of the verifier. These disposable
	// fixtures have no successor key, so all three successor fields are empty.
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	installation := sha256.Sum256([]byte("test installation"))
	macID := sha256.Sum256([]byte("test MAC identifier"))
	keyID := sha256.Sum256(pub)
	sign := func(seq uint64, hash []byte) string {
		created := uint64(1797296000123456) + seq
		message := []byte("shapebox/audit-checkpoint/v1\x00")
		for _, field := range [][]byte{installation[:], binary.BigEndian.AppendUint64(nil, seq), hash, binary.BigEndian.AppendUint64(nil, created), keyID[:], macID[:], nil, nil, nil} {
			message = binary.BigEndian.AppendUint32(message, uint32(len(field)))
			message = append(message, field...)
		}
		return fmt.Sprintf(`{"seq":%d,"installation_id":"%x","created_micros":%d,"mac_key_id":"%x","row_hash":"%x","key_id":"%x","signature":"%x"}`+"\n", seq, installation, created, macID, hash, keyID, ed25519.Sign(key, message))
	}
	return pub, installation, sign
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
	check := func(raw string, code int, result string, last, tail int64, failure *audit.Failure) {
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
		err := run(args, &out)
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
			if fields["last_signed_seq"] != nil || fields["unsigned_events"] != nil {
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
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, q+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	check(first, 0, audit.ResultPass, 1, 0, nil)
	second := add("node-b")
	check(first, 0, audit.ResultPassUnanchoredTail, 1, 1, nil)
	check(first+sign(2, second), 0, audit.ResultPass, 2, 0, nil)
	includeBoundary = true
	check(first, 0, audit.ResultPassUnanchoredTail, 1, 1, nil)
	check(first+sign(2, second), 0, audit.ResultPass, 2, 0, nil)
	// A valid signature for a different history must fail at the signed row.
	second[0] ^= 1
	check(first+sign(2, second), 4, audit.ResultFail, 0, 0, &audit.Failure{Seq: 2, Kind: "anchor_mismatch"})
}
