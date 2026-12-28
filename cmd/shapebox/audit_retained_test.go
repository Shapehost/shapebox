package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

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

func TestAuditReviewRetained(t *testing.T) {
	key, id, sign := checkpointTestSigner(t)
	dir := t.TempDir()
	rows, checkpoints := filepath.Join(dir, "rows"), filepath.Join(dir, "checkpoints")
	write := func(path, value string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-400 * 24 * time.Hour)
	prev := sha256.Sum256([]byte("previous"))
	history := sign(2, prev[:])
	var data string
	for i, at := range []time.Time{cutoff, cutoff.Add(time.Microsecond), cutoff.Add(-time.Hour), now.Add(time.Hour)} {
		r := audit.Row{Seq: int64(i + 3), OccurredAt: at, Schema: audit.Schema, PrevHash: prev[:], Details: []byte("{}"), ActorID: "sensitive-actor"}
		r.RowHash = audit.Hash(r, r.PrevHash)
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		data += string(line) + "\n"
		prev = [32]byte(r.RowHash)
		if r.Seq != 3 {
			history += sign(uint64(r.Seq), prev[:])
		}
	}
	values := map[string]string{
		"rows": rows, "rows-sha256": write(rows, data), "checkpoints": checkpoints, "sha256": write(checkpoints, history),
		"installation-id": fmt.Sprintf("%x", id), "public-key": fmt.Sprintf("%x", key), "head-seq": "6", "head-hash": fmt.Sprintf("%x", prev),
		"previous-boundary": "2", "proposed-cut": "4", "checked-at": now.Format(time.RFC3339),
	}
	var out bytes.Buffer
	command := func(extra ...string) error {
		out.Reset()
		args := []string{"audit", "review-retained"}
		for k, v := range values {
			if v != "" {
				args = append(args, "--"+k, v)
			}
		}
		return run(append(args, extra...), &out)
	}
	verify := func() audit.ExpiryReview {
		t.Helper()
		var report checkpointReport
		if err := command(); err != nil || json.Unmarshal(out.Bytes(), &report) != nil || report.ProposedCut == nil || report.Result != audit.ResultPass || report.MACChecked || report.LastSignedSeq == nil || *report.LastSignedSeq != 6 || strings.Contains(out.String(), "sensitive-actor") {
			t.Fatal("unexpected report", err)
		}
		return *report.ProposedCut
	}
	baseline := verify()
	if r := baseline; r.Events != 4 || r.PreviousBoundary != 2 || r.Boundary != 4 || r.WouldRemoveYounger != 1 || r.WouldKeepExpired != 1 || r.Future != 1 || r.Expired != 2 || r.DeletionAuthorized || r.HoldStatus != "unknown" {
		t.Fatal(r)
	}
	// Exact byte pins also work for a retained suffix without a final LF.
	trimmed := strings.TrimSuffix(data, "\n")
	values["rows-sha256"] = write(rows, trimmed)
	values["rows-bytes"] = fmt.Sprint(len(trimmed))
	if got := verify(); got != baseline {
		t.Fatal("retained suffix changed with optional final LF omitted", got)
	}
	delete(values, "rows-bytes")
	values["rows-sha256"] = write(rows, data)
	reject := func(extra ...string) {
		t.Helper()
		if err := command(extra...); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "sensitive-actor") || strings.Contains(err.Error(), dir) {
			t.Fatal("unsafe or successful rejection")
		}
	}
	for k, v := range values {
		reject("--"+k, v)
		values[k] = ""
		reject()
		values[k] = v
	}
	reject("--database-url-file", rows)
	for k, v := range map[string]string{"head-seq": "5", "head-hash": values["sha256"], "previous-boundary": "1", "proposed-cut": "3", "checked-at": "2026-01-01T00:00:00+00:00", "public-key": values["installation-id"], "installation-id": values["public-key"], "sha256": values["rows-sha256"], "rows-sha256": values["sha256"]} {
		old := values[k]
		values[k] = v
		reject()
		values[k] = old
	}
	for _, p := range []string{rows, checkpoints} {
		if err := os.Chmod(p, 0644); err != nil {
			t.Fatal(err)
		}
		reject()
		if err := os.Chmod(p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{data + "\n", strings.Replace(data, "{", `{"Seq":3,`, 1), strings.Replace(data, "{", `{"Extra":0,`, 1), strings.Replace(data, "sensitive-actor", "changed", 1), strings.Split(data, "\n")[0], ""} {
		values["rows-sha256"] = write(rows, bad)
		reject()
	}
	values["previous-boundary"] = "6"
	values["proposed-cut"] = "6"
	if r := verify(); r.Events != 0 || r.DeletionAuthorized {
		t.Fatal(r)
	}
}

func TestAuditReviewRetainedGenesis(t *testing.T) {
	key, id, sign := checkpointTestSigner(t)
	dir := t.TempDir()
	rows, checkpoints := filepath.Join(dir, "rows"), filepath.Join(dir, "checkpoints")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-400 * 24 * time.Hour)
	var prev [32]byte
	var lines, signed []string
	for i, at := range []time.Time{cutoff, cutoff.Add(time.Microsecond), cutoff.Add(-time.Hour)} {
		r := audit.Row{Seq: int64(i + 1), OccurredAt: at, Schema: audit.Schema, PrevHash: prev[:], Details: []byte("{}")}
		r.RowHash = audit.Hash(r, r.PrevHash)
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(line)+"\n")
		prev = [32]byte(r.RowHash)
		if r.Seq != 2 {
			signed = append(signed, sign(uint64(r.Seq), prev[:]))
		}
	}
	write := func(path string, parts []string) string {
		t.Helper()
		data := []byte(strings.Join(parts, ""))
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	rowPin := write(rows, lines)
	historyPin := write(checkpoints, signed)
	var out bytes.Buffer
	command := func(extra ...string) error {
		out.Reset()
		args := []string{"audit", "review-retained", "--rows", rows, "--rows-sha256", rowPin,
			"--checkpoints", checkpoints, "--sha256", historyPin, "--installation-id", fmt.Sprintf("%x", id),
			"--public-key", fmt.Sprintf("%x", key), "--head-seq", "3", "--head-hash", fmt.Sprintf("%x", prev),
			"--checked-at", now.Format(time.RFC3339)}
		return run(append(args, extra...), &out)
	}
	for _, tc := range []struct{ cut, younger, overdue int64 }{{0, 0, 2}, {1, 0, 1}, {3, 1, 0}} {
		var report checkpointReport
		if err := command("--genesis", "--proposed-cut", fmt.Sprint(tc.cut)); err != nil ||
			json.Unmarshal(out.Bytes(), &report) != nil || report.Result != audit.ResultPass || report.ProposedCut == nil {
			t.Fatal("missing genesis report", err)
		}
		r := report.ProposedCut
		if r.PreviousBoundary != 0 || r.Boundary != tc.cut || r.Events != 3 || r.Expired != 2 ||
			r.ExpiredPrefix != 1 || r.BlockedExpired != 1 || r.WouldRemoveYounger != tc.younger ||
			r.WouldKeepExpired != tc.overdue || r.DeletionAuthorized || r.HoldStatus != "unknown" {
			t.Fatal(r)
		}
	}
	reject := func(args ...string) {
		t.Helper()
		if err := command(args...); err == nil || out.Len() != 0 {
			t.Fatalf("expected refusal without report for %v", args)
		}
	}
	reject("--genesis")
	size := fmt.Sprint(len(strings.Join(lines, "")))
	reject("--genesis", "--rows-bytes", size)
	reject("--genesis", "--proposed-cut=0", "--rows-bytes", size, "--rows-bytes", size)
	for _, bad := range []string{"0", "+" + size, "0" + size, "-1", "68719476737"} {
		reject("--genesis", "--proposed-cut=0", "--rows-bytes", bad)
	}
	rowPin = write(rows, []string{strings.ReplaceAll(strings.Join(lines, ""), "\n", "\r\n")})
	reject("--genesis", "--proposed-cut=0")
	rowPin = write(rows, lines)
	reject("--proposed-cut=0")
	reject("--previous-boundary=0", "--proposed-cut=0")
	reject("--previous-boundary=1", "--proposed-cut=0")
	reject("--genesis", "--previous-boundary=1", "--proposed-cut=1")
	reject("--genesis=false", "--proposed-cut=1")
	reject("--genesis", "--genesis", "--proposed-cut=1")
	reject("--genesis", "--proposed-cut=0", "--proposed-cut=1")
	for _, cut := range []string{"-1", "00", "+1", "2", "4"} {
		reject("--genesis", "--proposed-cut="+cut)
	}
	rowPin = write(rows, lines[1:]) // A valid suffix cannot stand in for the full chain.
	reject("--genesis", "--proposed-cut=1")
}

func TestRetainedRowFraming(t *testing.T) {
	row := audit.Row{OccurredAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	row.ActorID = strings.Repeat("x", (64<<10)-len(raw))
	raw, err = json.Marshal(row)
	if err != nil || len(raw) != 64<<10 {
		t.Fatal(len(raw), err)
	}
	for _, suffix := range []string{"", "\n", " ", "\r\n", "\n\n"} {
		n := 0
		refused := false
		for _, err := range retainedRows(strings.NewReader(string(raw)+suffix), 0, nil) {
			if err != nil {
				refused = true
				break
			}
			n++
		}
		valid := suffix == "" || suffix == "\n"
		if refused == valid || (valid && n != 1) {
			t.Fatalf("suffix %q: count %d refusal %v", suffix, n, refused)
		}
	}
}

func TestAuditReviewRetainedExactAgeCut(t *testing.T) {
	pub, installation, sign := checkpointTestSigner(t)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	cutoff := now.Add(-400 * 24 * time.Hour)
	for _, tc := range []struct {
		name          string
		previous, cut int
		times         []time.Time
		exact         bool
	}{
		{"microsecond", 0, 1, []time.Time{cutoff, cutoff.Add(time.Microsecond)}, true},
		{"all expired", 0, 2, []time.Time{cutoff, cutoff}, true},
		{"younger", 0, 2, []time.Time{cutoff, cutoff.Add(time.Microsecond)}, false},
		{"overdue", 0, 0, []time.Time{cutoff, now}, false},
		{"clock correction", 0, 1, []time.Time{now, cutoff}, false},
		{"future only", 0, 1, []time.Time{cutoff, now.Add(time.Microsecond)}, false},
		{"later cut", 1, 2, []time.Time{cutoff, cutoff, now}, true},
		{"later mixed", 1, 2, []time.Time{cutoff, now, cutoff}, false},
		{"no expiry due", 1, 1, []time.Time{cutoff, now}, true},
		{"empty suffix", 1, 1, []time.Time{cutoff}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var prev [32]byte
			var lines, history, kept bytes.Buffer
			for i, at := range tc.times {
				row := audit.Row{Seq: int64(i + 1), OccurredAt: at, Schema: audit.Schema, PrevHash: prev[:], Details: []byte("{}")}
				row.RowHash = audit.Hash(row, row.PrevHash)
				if i >= tc.previous {
					if err := json.NewEncoder(&lines).Encode(row); err != nil {
						t.Fatal(err)
					}
				}
				if i >= tc.cut {
					if err := json.NewEncoder(&kept).Encode(row); err != nil {
						t.Fatal(err)
					}
				}
				prev = [32]byte(row.RowHash)
				history.WriteString(sign(uint64(i+1), prev[:]))
			}
			args := []string{"audit", "review-retained", "--rows", filepath.Join(dir, "rows"), "--rows-sha256", write("rows", lines.Bytes()),
				"--checkpoints", filepath.Join(dir, "history"), "--sha256", write("history", history.Bytes()), "--installation-id", fmt.Sprintf("%x", installation),
				"--public-key", fmt.Sprintf("%x", pub), "--head-seq", fmt.Sprint(len(tc.times)), "--head-hash", fmt.Sprintf("%x", prev),
				"--checked-at", now.Format(time.RFC3339), "--proposed-cut", fmt.Sprint(tc.cut)}
			if tc.previous == 0 {
				args = append(args, "--genesis")
			} else {
				args = append(args, "--previous-boundary", fmt.Sprint(tc.previous))
			}
			var out bytes.Buffer
			if err := run(args, &out); err != nil || bytes.Contains(out.Bytes(), []byte("exact_age_cut")) {
				t.Fatal("default report changed", err)
			}
			for _, extra := range [][]string{{"--retained-rows-pin"}, {"--require-exact-age-cut", "--retained-rows-pin=false"}, {"--require-exact-age-cut", "--retained-rows-pin", "--retained-rows-pin"}, {"--require-exact-age-cut=false"}, {"--require-exact-age-cut", "--require-exact-age-cut"}} {
				out.Reset()
				if err := run(append(args, extra...), &out); err == nil || out.Len() != 0 {
					t.Fatal("invalid option accepted")
				}
			}
			out.Reset()
			err := run(append(args, "--require-exact-age-cut", "--retained-rows-pin"), &out)
			if !tc.exact {
				if err != errAuditAgeCut || commandFailure(err, io.Discard) != 1 || out.Len() != 0 {
					t.Fatal("age conflict accepted", err)
				}
				return
			}
			var report checkpointReport
			if err != nil || json.Unmarshal(out.Bytes(), &report) != nil || !report.ExactAgeCut || report.ProposedCut == nil ||
				report.ProposedCut.Expired != int64(tc.cut-tc.previous) || report.ProposedCut.HoldStatus != "unknown" || report.ProposedCut.DeletionAuthorized {
				t.Fatal("incorrect strict report", err)
			}
			want := audit.RowsPin{Bytes: int64(kept.Len()), SHA256: fmt.Sprintf("%x", sha256.Sum256(kept.Bytes())), HeadHash: fmt.Sprintf("%x", prev)}
			if report.RetainedRowsPin == nil || *report.RetainedRowsPin != want {
				t.Fatal("wrong retained rows pin")
			}
			if lines.Len() > 0 {
				args[5] = write("rows", bytes.TrimSuffix(lines.Bytes(), []byte("\n")))
				out.Reset()
				report = checkpointReport{}
				if err := run(append(args, "--require-exact-age-cut", "--retained-rows-pin"), &out); err != nil || json.Unmarshal(out.Bytes(), &report) != nil || report.RetainedRowsPin == nil || *report.RetainedRowsPin != want {
					t.Fatal("lost canonical final LF", err)
				}
				out.Reset()
				write("rows", lines.Bytes())
				if err := run(append(args, "--require-exact-age-cut", "--retained-rows-pin"), &out); err != errRetainedInput || out.Len() != 0 {
					t.Fatal("published despite input digest mismatch", err)
				}
			}
		})
	}
}
