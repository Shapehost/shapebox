//go:build linux

package guestfilestream

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Start from real records so the second value always agrees with the
// authoritative command. Neither conflicting fields nor aliases are valid
// evidence of a preparation, publication or release after engine restart.
func TestAmbiguousJournalAfterReopen(t *testing.T) {
	for _, tc := range []struct{ entry, before, after string }{
		{"intent.json", `"command":`, `"command":null,"command":`},
		{"allocated.json", `"inode":`, `"Inode":`},
		{"prepared.json", `"size":`, `"size":0,"size":`},
		{"committed.json", `"state":`, `"state":"released","state":`},
		{"released.json", `"state":`, `"state":"committed","state":`},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := t.Context()
			data := bytes.Repeat([]byte{0, 1, 2, 255}, 32769)
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			switch tc.entry {
			case "committed.json":
				if _, err := e.Commit(ctx, c, d); err != nil {
					t.Fatal(err)
				}
			case "released.json":
				if _, err := e.Release(ctx, c); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(journalDir(root, c.TransferID), tc.entry)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.ReplaceAll(raw, []byte(tc.before), []byte(tc.after))
			if bytes.Equal(raw, changed) {
				t.Fatal("fixture field missing")
			}
			if err = os.WriteFile(path, changed, 0600); err != nil {
				t.Fatal(err)
			}
			before := lstree(t, root)
			restarted := reopen(t, root, c.AgentEpoch)
			check := func(action string, err error) {
				t.Helper()
				var j *JournalError
				if !errors.As(err, &j) || j.Kind != JournalUnreadable || j.Entry != tc.entry || j.TransferID != c.TransferID || !IsJournalRepair(err) {
					t.Errorf("%s: expected typed repair requirement, got %v", action, err)
				}
			}
			_, err = restarted.Lookup(ctx, c)
			check("lookup", err)
			_, err = restarted.Commit(ctx, c, d)
			check("commit", err)
			_, err = restarted.Release(ctx, c)
			check("release", err)
			check("sweep", restarted.Sweep(ctx, c.ExpiresAt.Add(Retention)))
			if !reflect.DeepEqual(before, lstree(t, root)) {
				t.Fatal("ambiguous record changed workspace or journal")
			}
			// A reviewed repair moves the complete damaged transfer. Preserve its
			// exact bytes and refuse to readmit its ID, then prove capacity reuse.
			target := JournalFault{TransferID: c.TransferID, Kind: JournalUnreadable}
			r := mustRepair(t, restarted, repairOf(target, repairRID, false))
			if !r.Applied {
				t.Fatal("repair", r.Refusal)
			}
			moved := filepath.Join(root, QuarantineDirectory, c.TransferID, repairBase(RepairActionTransfer, repairRID), tc.entry)
			if b, err := os.ReadFile(moved); err != nil || !bytes.Equal(b, changed) {
				t.Fatal("repair lost journal history", err)
			}
			var j *JournalError
			if _, err = restarted.Prepare(ctx, c); !errors.As(err, &j) || j.Kind != JournalRepaired {
				t.Fatal("repaired ID reused", err)
			}
			other := commandAt("2", "other.bin", c.AgentEpoch, data)
			next := preparedPut(t, restarted, other, data)
			if r, err := restarted.Commit(ctx, other, next); err != nil || !r.ValidFor(other) {
				t.Fatal("new commit", err)
			}
			if b, err := os.ReadFile(filepath.Join(root, "workspace", other.Name)); err != nil || !bytes.Equal(b, data) {
				t.Fatal("post-repair upload differs", err)
			}
		})
	}
}

// An interrupted write with conflicting fields is not a prefix the engine
// could have written. Recovery must leave it for the operator.
func TestAmbiguousPendingIsNotTorn(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("stage")
	c := engineCommand("1", data)
	preparedPut(t, e, c, data)
	path := filepath.Join(journalDir(root, c.TransferID), "commit.json.pending")
	if err := os.WriteFile(path, []byte(`{"command":{},"command":`), 0600); err != nil {
		t.Fatal(err)
	}
	before := lstree(t, root)
	var j *JournalError
	if _, err := e.Release(t.Context(), c); !errors.As(err, &j) || j.Kind != JournalUnreadable || j.Entry != "commit.json.pending" {
		t.Fatal("conflicting prefix classified as torn", err)
	}
	if !reflect.DeepEqual(before, lstree(t, root)) {
		t.Fatal("release changed ambiguous pending record")
	}
}

func TestAmbiguousEvidenceSurvivesPrune(t *testing.T) {
	for _, kind := range []string{"automatic", "operator"} {
		t.Run(kind, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := t.Context()
			data := []byte("quarantined transfer")
			c := engineCommand("1", data)
			preparedPut(t, e, c, data)
			var base string
			if kind == "operator" {
				if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "prepared.json"), []byte("unreadable"), 0600); err != nil {
					t.Fatal(err)
				}
				target := JournalFault{TransferID: c.TransferID, Kind: JournalUnreadable}
				if r := mustRepair(t, e, repairOf(target, repairRID, false)); !r.Applied {
					t.Fatal("repair", r.Refusal)
				}
				base = repairBase(RepairActionTransfer, repairRID)
			} else {
				if _, err := e.Release(ctx, c); err != nil {
					t.Fatal(err)
				}
				base = plantEvidence(t, root, c.TransferID, RecoveryTornPending, "release.json.pending", []byte(`{"command":`), true, aged())
			}
			path := filepath.Join(root, QuarantineDirectory, c.TransferID, base+".json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			raw = append([]byte(`{"transfer_id":"other",`), raw[1:]...)
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			before := lstree(t, root)
			var j *JournalError
			err = e.pruneQuarantine(ctx, c.ExpiresAt.Add(QuarantineRetention))
			if !errors.As(err, &j) || j.Kind != JournalUnreadable || j.Entry != base+".json" {
				t.Fatal("ambiguous evidence accepted", err)
			}
			if !reflect.DeepEqual(before, lstree(t, root)) {
				t.Fatal("pruning destroyed ambiguous evidence")
			}
		})
	}
}
