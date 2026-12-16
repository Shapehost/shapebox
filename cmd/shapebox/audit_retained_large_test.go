package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestAuditReviewRetainedRowsBytes(t *testing.T) {
	checkGenesisRowsFile(t, 5, true)
}

func TestAuditReviewRetainedGenesisMillion(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_AUDIT_MILLION") != "1" {
		t.Skip("set SHAPEBOX_TEST_AUDIT_MILLION=1 to generate a million audit events")
	}
	checkGenesisRowsFile(t, 1_000_000, false)
}

func checkGenesisRowsFile(t *testing.T, count int64, checkMismatches bool) {
	t.Helper()
	key, id, sign := checkpointTestSigner(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "rows.jsonl")
	checkpoints := filepath.Join(dir, "checkpoints.ndjson")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	writer := bufio.NewWriterSize(io.MultiWriter(file, digest), 64<<10)
	encoder := json.NewEncoder(writer)
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cutoff := now.AddDate(0, 0, -400)
	cut := count - 1
	var history string
	row := audit.Row{Schema: audit.Schema, Details: []byte("{}"), RowHash: make([]byte, sha256.Size)}
	for seq := int64(1); seq <= count; seq++ {
		row.Seq = seq
		row.EventID = fmt.Sprintf("%032x", seq)
		row.OccurredAt = cutoff
		if seq == cut {
			// A clock correction puts the signed head back at the cutoff.
			row.OccurredAt = cutoff.Add(time.Microsecond)
		}
		row.PrevHash = row.RowHash
		row.RowHash = audit.Hash(row, row.PrevHash)
		if err := encoder.Encode(row); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if seq == cut || seq == count {
			history += sign(uint64(seq), row.RowHash)
		}
	}
	if err := writer.Flush(); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpoints, []byte(history), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"audit", "review-retained", "--genesis", "--proposed-cut", fmt.Sprint(cut),
		"--installation-id", fmt.Sprintf("%x", id), "--public-key", fmt.Sprintf("%x", key),
		"--checkpoints", checkpoints, "--sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(history))),
		"--rows", path, "--rows-sha256", fmt.Sprintf("%x", digest.Sum(nil)), "--head-seq", fmt.Sprint(count),
		"--head-hash", fmt.Sprintf("%x", row.RowHash), "--checked-at", now.Format(time.RFC3339)}
	var out bytes.Buffer
	runWithSize := func(size int64) error {
		out.Reset()
		return run(append(args, "--rows-bytes", fmt.Sprint(size)), &out)
	}
	if err := runWithSize(info.Size()); err != nil {
		t.Fatal(err)
	}
	var report checkpointReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Result != audit.ResultPass ||
		report.LastSignedSeq == nil || *report.LastSignedSeq != count || report.UnsignedEvents == nil ||
		*report.UnsignedEvents != 0 || report.ProposedCut == nil {
		t.Fatal("expected signed head and genesis review", err)
	}
	r := report.ProposedCut
	if r.PreviousBoundary != 0 || r.Boundary != cut || r.Events != count || r.Expired != count-1 ||
		r.ExpiredPrefix != count-2 || r.BlockedExpired != 1 || r.Future != 0 || r.WouldRemoveYounger != 1 ||
		r.WouldKeepExpired != 1 || r.HoldStatus != "unknown" || r.DeletionAuthorized {
		t.Fatal(r)
	}
	t.Logf("verified %d events in %d bytes with signed cut at %d", count, info.Size(), cut)
	if checkMismatches {
		for _, size := range []int64{info.Size() - 1, info.Size() + 1} {
			if err := runWithSize(size); err == nil || out.Len() != 0 {
				t.Fatalf("size mismatch %d produced a report or succeeded", size)
			}
		}
	}
}
