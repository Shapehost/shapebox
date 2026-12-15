package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
	if r := verify(); r.Events != 4 || r.PreviousBoundary != 2 || r.Boundary != 4 || r.WouldRemoveYounger != 1 || r.WouldKeepExpired != 1 || r.Future != 1 || r.Expired != 2 || r.DeletionAuthorized || r.HoldStatus != "unknown" {
		t.Fatal(r)
	}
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
