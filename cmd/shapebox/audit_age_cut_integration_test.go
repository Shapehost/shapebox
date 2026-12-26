//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

type ageCutCase struct {
	name                     string
	previous, cut            int64
	younger, overdue, future int64
}

// The signed chain stays intact. Only the synthetic export omits the rows
// through previous. Compare the CLI reports at the database observation time,
// without a second clock read or trusting pins calculated from the export.
func checkAgeCutReplay(t *testing.T, db *sql.DB, database, history string, installation [32]byte, pub, head []byte, seq int64, c ageCutCase) {
	t.Helper()
	t.Run("age_cut_"+c.name, func(t *testing.T) {
		dir := t.TempDir()
		checkpoints, rows := filepath.Join(dir, "checkpoints"), filepath.Join(dir, "rows")
		if err := os.WriteFile(checkpoints, []byte(history), 0600); err != nil {
			t.Fatal(err)
		}
		common := []string{"--installation-id", fmt.Sprintf("%x", installation), "--public-key", fmt.Sprintf("%x", pub),
			"--checkpoints", checkpoints, "--sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(history))), "--proposed-cut", fmt.Sprint(c.cut)}
		fromCut := append([]string(nil), common...)
		if c.previous != 0 {
			common = append(common, "--previous-boundary", fmt.Sprint(c.previous))
		}
		verify := append([]string{"audit", "verify-checkpoints", "--database-url-file", database, "--rows-pin"}, common...)
		exact := c.younger == 0 && c.overdue == 0 && c.future == 0
		const strict = "--require-exact-age-cut"
		// On conflicts, obtain comparison pins in diagnostic mode. The strict
		// command must return no output at all, including no row digest.
		reject := func(args []string) {
			t.Helper()
			var out bytes.Buffer
			err := run(append(args, strict), &out)
			if err != errAuditAgeCut || commandFailure(err, io.Discard) != 1 || out.Len() != 0 {
				t.Fatal("age conflict did not withhold all output", err)
			}
		}
		if exact {
			verify = append(verify, strict, "--retained-rows-pin")
		} else {
			reject(verify)
			reject(append(verify, "--retained-rows-pin"))
		}
		var out bytes.Buffer
		var online checkpointReport
		if err := run(verify, &out); err != nil || json.Unmarshal(out.Bytes(), &online) != nil || bytes.Contains(out.Bytes(), []byte("fixture-private")) {
			t.Fatal("database command failed or exposed private data", err)
		}
		cut, pin := online.ProposedCut, online.RowsPin
		if online.Result != audit.ResultPass || online.ExactAgeCut != exact || online.LastSignedSeq == nil || *online.LastSignedSeq != seq ||
			online.UnsignedEvents == nil || *online.UnsignedEvents != 0 || cut == nil || cut.Events != seq-c.previous || cut.PreviousBoundary != c.previous || cut.Boundary != c.cut ||
			cut.WouldRemoveYounger != c.younger || cut.WouldKeepExpired != c.overdue || cut.Future != c.future || cut.DeletionAuthorized || cut.HoldStatus != "unknown" {
			t.Fatal("unexpected signed age review")
		}
		if exact {
			suffix := online.RetainedRowsPin
			kept := auditFixtureRows(t, db, c.cut)
			if suffix == nil || suffix.HeadHash != fmt.Sprintf("%x", head) || suffix.Bytes != int64(len(kept)) || suffix.SHA256 != fmt.Sprintf("%x", sha256.Sum256(kept)) {
				t.Fatal("independent retained rows differ from predicted suffix")
			}
			if err := os.WriteFile(rows, kept, 0600); err != nil {
				t.Fatal(err)
			}
			replayArgs := append([]string{"audit", "review-retained", "--rows", rows, "--rows-sha256", suffix.SHA256,
				"--head-seq", fmt.Sprint(seq), "--head-hash", suffix.HeadHash, "--checked-at", cut.CheckedAt.UTC().Format(time.RFC3339Nano), strict}, fromCut...)
			if c.cut == 0 {
				replayArgs = append(replayArgs, "--genesis")
			} else {
				replayArgs = append(replayArgs, "--previous-boundary", fmt.Sprint(c.cut))
			}
			if suffix.Bytes != 0 {
				replayArgs = append(replayArgs, "--rows-bytes", fmt.Sprint(suffix.Bytes))
			}
			var post checkpointReport
			out.Reset()
			if err := run(replayArgs, &out); err != nil || json.Unmarshal(out.Bytes(), &post) != nil || post.Result != audit.ResultPass || !post.ExactAgeCut || post.LastSignedSeq == nil || *post.LastSignedSeq != seq ||
				post.ProposedCut == nil || post.ProposedCut.PreviousBoundary != c.cut || post.ProposedCut.Boundary != c.cut || post.ProposedCut.Events != seq-c.cut || post.ProposedCut.DeletionAuthorized || post.ProposedCut.HoldStatus != "unknown" {
				t.Fatal("retained suffix failed independent replay", err)
			}
		} else if online.RetainedRowsPin != nil {
			t.Fatal("unexpected retained digest")
		}
		raw := auditFixtureRows(t, db, c.previous)
		if pin == nil || pin.Bytes != int64(len(raw)) || pin.SHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) || pin.HeadHash != fmt.Sprintf("%x", head) {
			t.Fatal("independent export differs from the signed database snapshot")
		}
		if err := os.WriteFile(rows, raw, 0600); err != nil {
			t.Fatal(err)
		}
		offline := append([]string{"audit", "review-retained", "--rows", rows, "--rows-sha256", pin.SHA256,
			"--head-seq", fmt.Sprint(*online.LastSignedSeq), "--head-hash", pin.HeadHash, "--checked-at", cut.CheckedAt.UTC().Format(time.RFC3339Nano)}, common...)
		if c.previous == 0 {
			offline = append(offline, "--genesis")
		}
		if pin.Bytes > 0 {
			offline = append(offline, "--rows-bytes", fmt.Sprint(pin.Bytes))
		}
		if exact {
			offline = append(offline, strict, "--retained-rows-pin")
		} else {
			reject(offline)
			reject(append(offline, "--retained-rows-pin"))
		}
		out.Reset()
		var replay struct {
			checkpointReport
			RowsSHA256 string `json:"rows_sha256"`
			HeadHash   string `json:"head_hash"`
		}
		online.RowsPin = nil // Offline reports repeat the two digests as top-level fields.
		if err := run(offline, &out); err != nil || json.Unmarshal(out.Bytes(), &replay) != nil || bytes.Contains(out.Bytes(), []byte("fixture-private")) ||
			replay.RowsSHA256 != pin.SHA256 || replay.HeadHash != pin.HeadHash || !reflect.DeepEqual(online, replay.checkpointReport) {
			t.Fatal("offline and database commands disagree", err)
		}
	})
}
