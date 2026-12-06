//go:build linux

package guestfilestream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// BRW-80 operator repair: Engine.Repair moves exactly the entry (or the whole
// transfer) a repair-kind JournalError names into the quarantine, after
// durable evidence, and refuses anything else. These cases are hostile
// journal contents in the style of SEC-82: links out of the journal, special
// files, hard links, nested trees and names that cannot be named back.

var repairRID = strings.Repeat("7", 32)

type repairCase struct {
	name string
	// setup damages the prepared transfer c (journal dir) and may use outside.
	setup func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor)
	want  JournalFault // Entry "?" means any entry of that kind
	// blocks: the fault refuses every other Prepare until repaired.
	blocks bool
}

func outsideSecret(t *testing.T, outside string) string {
	t.Helper()
	p := filepath.Join(outside, "secret")
	if err := os.WriteFile(p, []byte("outside the journal"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func repairCases(id string) []repairCase {
	write := func(t *testing.T, p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return []repairCase{
		{"unknown_file", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			write(t, filepath.Join(dir, "stray"), "junk")
		}, JournalFault{id, "stray", JournalUnknownEntry}, true},
		{"unknown_tree_with_outward_link", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			if err := os.MkdirAll(filepath.Join(dir, "nested", "deeper"), 0700); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "nested", "deeper", "f"), "deep")
			if err := os.Symlink(outside, filepath.Join(dir, "nested", "out")); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "nested", JournalUnknownEntry}, true},
		{"unknown_symlink_to_outside_dir", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "linked", JournalUnknownEntry}, true},
		{"record_symlink_out", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			p := filepath.Join(dir, "prepared.json")
			raw, _ := os.ReadFile(p)
			write(t, filepath.Join(outside, "secret"), string(raw))
			os.Remove(p)
			if err := os.Symlink(filepath.Join(outside, "secret"), p); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "prepared.json", JournalUnsafeEntry}, true},
		{"record_fifo", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			p := filepath.Join(dir, "allocated.json")
			os.Remove(p)
			if err := unix.Mkfifo(p, 0600); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "allocated.json", JournalUnsafeEntry}, true},
		{"record_hardlinked_out", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			os.Remove(filepath.Join(outside, "secret"))
			if err := os.Link(filepath.Join(dir, "prepared.json"), filepath.Join(outside, "secret")); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "prepared.json", JournalUnsafeEntry}, true},
		{"record_unreadable", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			write(t, filepath.Join(dir, "prepared.json"), "garbage, not a record")
		}, JournalFault{id, "prepared.json", JournalUnreadable}, true},
		{"record_foreign", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			other := c
			other.Name = "elsewhere.bin"
			raw, err := json.Marshal(diskRecord{Command: other, Descriptor: &d})
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "prepared.json"), string(raw))
		}, JournalFault{id, "prepared.json", JournalForeignRecord}, true},
		{"missing_intent", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			os.Remove(filepath.Join(dir, "intent.json"))
		}, JournalFault{id, "?", JournalMissingIntent}, true},
		{"torn_commit_after_publish", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			setFault(t, func(s string, n int) (int, error) {
				if s == "committed.json:create" {
					return -1, errStop
				}
				return -1, nil
			})
			e.Commit(context.Background(), c, d)
			fault = nil
			write(t, filepath.Join(dir, "commit.json"), `{"command":`)
			e.Lookup(context.Background(), c) // quarantines the torn record
		}, JournalFault{id, "commit.json", JournalInconsistent}, false},
		{"transfer_mode", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			if err := os.Chmod(dir, 0750); err != nil {
				t.Fatal(err)
			}
		}, JournalFault{id, "", JournalUnsafeEntry}, true},
		{"too_many_entries", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			for i := 0; i < maxTransferEntries; i++ {
				write(t, filepath.Join(dir, fmt.Sprintf("x%d", i)), "x")
			}
		}, JournalFault{id, "", JournalUnknownEntry}, true},
		{"unnameable_entry", func(t *testing.T, e *Engine, root, dir, outside string, c Command, d Descriptor) {
			write(t, filepath.Join(dir, "bad\x01name\n"), "x")
		}, JournalFault{id, "", JournalUnknownEntry}, true},
	}
}

func findFault(t *testing.T, faults []JournalFault, want JournalFault) JournalFault {
	t.Helper()
	for _, f := range faults {
		if f.TransferID == want.TransferID && f.Kind == want.Kind && (want.Entry == "?" || f.Entry == want.Entry) {
			return f
		}
	}
	t.Fatalf("diagnosis %v lacks %v", faults, want)
	return JournalFault{}
}

func repairOf(f JournalFault, rid string, dry bool) RepairRequest {
	return RepairRequest{Version: RepairVersion, RepairID: rid, Target: &f, DryRun: dry}
}

func mustRepair(t *testing.T, e *Engine, q RepairRequest) RepairReport {
	t.Helper()
	r, err := e.Repair(context.Background(), q)
	if err != nil || !r.ValidFor(q) {
		t.Fatal("repair", err, r)
	}
	return r
}

func TestOperatorRepairHostileJournalEntries(t *testing.T) {
	for _, tc := range repairCases(strings.Repeat("1", 32)) {
		t.Run(tc.name, func(t *testing.T) {
			e, root := engineFixture(t)
			ctx := context.Background()
			outside := t.TempDir()
			secret := outsideSecret(t, outside)
			data := []byte("repair me")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			dir := journalDir(root, c.TransferID)
			tc.setup(t, e, root, dir, outside, c, d)
			secretBytes, _ := os.ReadFile(secret)
			other := engineCommand("2", []byte("o"))
			other.Name = "other.bin"
			if tc.blocks {
				if _, err := e.Prepare(ctx, other); !IsJournalRepair(err) {
					t.Fatal("fault did not refuse the machine with a named repair", err)
				}
			}
			snap := tree(t, root)
			diag := mustRepair(t, e, RepairRequest{Version: RepairVersion})
			f := findFault(t, diag.Faults, tc.want)
			if !reflect.DeepEqual(tree(t, root), snap) {
				t.Fatal("diagnosis changed the guest")
			}
			// Targets that are not the current fault change nothing.
			otherKind := JournalUnreadable
			if f.Kind == otherKind {
				otherKind = JournalForeignRecord
			}
			for _, bad := range []struct {
				target JournalFault
				want   string
			}{
				{JournalFault{f.TransferID, f.Entry, otherKind}, RepairMismatch},
				{JournalFault{f.TransferID, "no-such-entry", f.Kind}, RepairMismatch},
				{JournalFault{strings.Repeat("3", 32), f.Entry, f.Kind}, RepairNotFound},
			} {
				r := mustRepair(t, e, repairOf(bad.target, repairRID, false))
				if r.Refusal != bad.want || r.Applied || r.Plan != nil {
					t.Fatal("mismatched target", bad.target, r)
				}
				if !reflect.DeepEqual(tree(t, root), snap) {
					t.Fatal("refused repair changed the guest", bad.target)
				}
			}
			if f.Kind == JournalInconsistent && f.Entry == "commit.json" {
				// The torn commit.json already left; only the transfer can move.
				if r := mustRepair(t, e, repairOf(f, repairRID, false)); r.Refusal != RepairEntryAbsent {
					t.Fatal("entry move of an absent commit.json", r)
				}
				f.Entry = ""
			}
			dry := mustRepair(t, e, repairOf(f, repairRID, true))
			if dry.Refusal != "" || dry.Applied || dry.Plan == nil || dry.Plan.Entry != f.Entry || !reflect.DeepEqual(tree(t, root), snap) {
				t.Fatal("dry run", dry)
			}
			applied := mustRepair(t, e, repairOf(f, repairRID, false))
			if !applied.Applied || applied.Plan.Device != dry.Plan.Device || applied.Plan.Inode != dry.Plan.Inode {
				t.Fatal("repair", applied)
			}
			action := RepairActionEntry
			moved := filepath.Join(dir, f.Entry)
			if f.Entry == "" {
				action, moved = RepairActionTransfer, dir
			}
			if _, err := os.Lstat(moved); !os.IsNotExist(err) {
				t.Fatal("repaired object still in the journal", err)
			}
			quarantine := filepath.Join(root, QuarantineDirectory, f.TransferID)
			if _, err := os.Lstat(filepath.Join(quarantine, repairBase(action, repairRID))); err != nil {
				t.Fatal("moved object not in the quarantine", err)
			}
			// Replays report the same repair; another target under its ID does not run.
			if again := mustRepair(t, e, repairOf(f, repairRID, false)); !again.Applied || !reflect.DeepEqual(again.Plan, applied.Plan) {
				t.Fatal("replay", again)
			}
			if again := mustRepair(t, e, repairOf(f, repairRID, true)); !again.Applied || !reflect.DeepEqual(again.Plan, applied.Plan) {
				t.Fatal("dry replay", again)
			}
			reuse := f
			reuse.Kind = otherKind
			if r := mustRepair(t, e, repairOf(reuse, repairRID, false)); r.Refusal != RepairIDReused {
				t.Fatal("repair ID reused", r)
			}
			// An entry move can expose the next fault of the same transfer;
			// the operator then moves the transfer under a new repair ID.
			for i := 0; ; i++ {
				diag = mustRepair(t, e, RepairRequest{Version: RepairVersion})
				var next *JournalFault
				for _, x := range diag.Faults {
					if x.TransferID == c.TransferID && Repairable(x.Kind) {
						x := x
						next = &x
					}
				}
				if next == nil {
					break
				}
				if i > 0 || next.Entry == "" && action == RepairActionTransfer {
					t.Fatal("repair left a fault", *next)
				}
				next.Entry = ""
				action = RepairActionTransfer
				if r := mustRepair(t, e, repairOf(*next, strings.Repeat("8", 32), false)); !r.Applied {
					t.Fatal("cascade repair", r)
				}
			}
			var j *JournalError
			if action == RepairActionTransfer {
				// A transfer moved whole never comes back under its ID.
				for name, op := range map[string]func() error{
					"prepare": func() error { _, err := e.Prepare(ctx, c); return err },
					"lookup":  func() error { _, err := e.Lookup(ctx, c); return err },
					"release": func() error { _, err := e.Release(ctx, c); return err },
				} {
					if err := op(); !errors.As(err, &j) || j.Kind != JournalRepaired || IsJournalRepair(err) || !errors.Is(err, ErrUncertain) {
						t.Fatal(name, "of a repaired transfer", err)
					}
				}
			} else {
				// A moved final record or payload leaves its transfer
				// release-only.
				if recordNames[f.Entry] || f.Entry == "payload" {
					if _, err := e.Prepare(ctx, c); !errors.As(err, &j) || j.Kind != JournalDamaged {
						t.Fatal("transfer with a moved record not damaged", err)
					}
				}
				if _, err := e.Release(ctx, c); err != nil {
					t.Fatal("release after an entry repair", err)
				}
			}
			if _, err := e.Prepare(ctx, other); err != nil {
				t.Fatal("machine still refuses new transfers", err)
			}
			if got, _ := os.ReadFile(secret); string(got) != string(secretBytes) {
				t.Fatal("repair touched a file outside the journal")
			}
			// Seven days on, the sweep prunes the quarantine, links unfollowed.
			if err := e.Sweep(ctx, time.Now().Add(QuarantineRetention+time.Hour)); err != nil {
				t.Fatal("prune", err)
			}
			if exists(quarantine) {
				t.Fatal("operator repair not pruned", names(t, quarantine))
			}
			if got, err := os.ReadFile(secret); err != nil || string(got) != string(secretBytes) {
				t.Fatal("prune touched a file outside the journal", err)
			}
			if exists(filepath.Join(root, "workspace", c.Name)) && f.Kind != JournalInconsistent {
				t.Fatal("repair published")
			}
		})
	}
}

func TestOperatorRepairRefusesNonRepairKinds(t *testing.T) {
	e, root := engineFixture(t)
	id := strings.Repeat("1", 32)
	snap := tree(t, root)
	valid := JournalFault{id, "stray", JournalUnknownEntry}
	for _, q := range []RepairRequest{
		{Version: 2},
		{Version: RepairVersion, RepairID: repairRID},
		{Version: RepairVersion, DryRun: true},
		{Version: RepairVersion, Target: &valid},
		{Version: RepairVersion, RepairID: "7", Target: &valid},
		repairOf(JournalFault{id, "", JournalHeldPending}, repairRID, false),
		repairOf(JournalFault{id, "", JournalHeldPayload}, repairRID, false),
		repairOf(JournalFault{id, "", JournalDamaged}, repairRID, false),
		repairOf(JournalFault{id, "", JournalQuarantine}, repairRID, false),
		repairOf(JournalFault{id, "", JournalRepaired}, repairRID, false),
		repairOf(JournalFault{id, "", JournalTornEntry}, repairRID, false),
		repairOf(JournalFault{id, "", ""}, repairRID, false),
		repairOf(JournalFault{"", "stray", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{"../" + id[3:], "", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{"A" + id[1:], "", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "../intent.json", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "a/b", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, ".", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "..", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "x\x00y", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "x y", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, "café", JournalUnknownEntry}, repairRID, false),
		repairOf(JournalFault{id, strings.Repeat("x", 129), JournalUnknownEntry}, repairRID, false),
	} {
		if _, err := e.Repair(context.Background(), q); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted", q, err)
		}
	}
	if !Repairable(JournalInconsistent) || Repairable(JournalHeldPending) || Repairable(JournalQuarantine) {
		t.Fatal("repairable kinds")
	}
	if !reflect.DeepEqual(tree(t, root), snap) {
		t.Fatal("refused request changed the guest")
	}
}

// A held fault (a live transfer's complete pending record) is not the
// operator's: the repair refuses it even when named exactly.
func TestOperatorRepairLeavesHeldFaults(t *testing.T) {
	e, root := engineFixture(t)
	data := []byte("held")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	setFault(t, func(s string, n int) (int, error) {
		if s == "commit.json:rename" {
			return -1, errStop
		}
		return -1, nil
	})
	e.Commit(context.Background(), c, d)
	fault = nil
	diag := mustRepair(t, e, RepairRequest{Version: RepairVersion})
	f := findFault(t, diag.Faults, JournalFault{c.TransferID, "commit.json.pending", JournalHeldPending})
	snap := tree(t, root)
	f.Kind = JournalUnknownEntry
	if r := mustRepair(t, e, repairOf(f, repairRID, false)); r.Refusal != RepairMismatch || len(r.Faults) != 1 || r.Faults[0].Kind != JournalHeldPending {
		t.Fatal("held fault repaired", r)
	}
	if !reflect.DeepEqual(tree(t, root), snap) {
		t.Fatal("refusal changed the guest")
	}
}

// A crash at every step of a repair leaves either nothing or durable
// evidence; a retry under the same repair ID completes exactly one move.
func TestOperatorRepairCrashAtEveryStep(t *testing.T) {
	var steps []string
	{
		e, root := engineFixture(t)
		c := engineCommand("1", []byte("s"))
		preparedPut(t, e, c, []byte("s"))
		os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "stray"), []byte("x"), 0600)
		setFault(t, func(s string, n int) (int, error) { steps = append(steps, s); return -1, nil })
		mustRepair(t, e, repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false))
		fault = nil
	}
	if len(steps) < 6 || steps[len(steps)-1] != "repair:move" {
		t.Fatal("steps", steps)
	}
	for _, s := range steps {
		for _, x := range crashesAt(s) {
			t.Run(s+"/"+x.label, func(t *testing.T) {
				e, root := engineFixture(t)
				c := engineCommand("1", []byte("s"))
				preparedPut(t, e, c, []byte("s"))
				dir := journalDir(root, c.TransferID)
				os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0600)
				q := repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false)
				hit := false
				setFault(t, func(name string, n int) (int, error) {
					if name != s || hit {
						return -1, nil
					}
					hit = true
					if x.keep != nil {
						return x.keep(n), x.err
					}
					return -1, x.err
				})
				if _, err := e.Repair(context.Background(), q); !hit || err == nil {
					t.Fatal("crash not reached", err)
				}
				fault = nil
				after := reopen(t, root, epochB)
				r := mustRepair(t, after, q)
				if !r.Applied || exists(filepath.Join(dir, "stray")) {
					t.Fatal("retry", r)
				}
				got := names(t, filepath.Join(root, QuarantineDirectory, c.TransferID))
				if strings.Join(got, " ") != repairBase(RepairActionEntry, repairRID)+" "+repairBase(RepairActionEntry, repairRID)+".json" {
					t.Fatal("quarantine after retry", got)
				}
			})
		}
	}
}

// The quarantine is beside the journal; a link planted there is refused, not
// followed, and nothing moves.
func TestOperatorRepairRefusesLinkedQuarantine(t *testing.T) {
	for _, where := range []string{"top", "transfer"} {
		t.Run(where, func(t *testing.T) {
			e, root := engineFixture(t)
			outside := t.TempDir()
			c := engineCommand("1", []byte("q"))
			preparedPut(t, e, c, []byte("q"))
			dir := journalDir(root, c.TransferID)
			os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0600)
			link := filepath.Join(root, QuarantineDirectory)
			if where == "transfer" {
				os.Mkdir(link, 0700)
				link = filepath.Join(link, c.TransferID)
			}
			if err := os.Symlink(outside, link); err != nil {
				t.Fatal(err)
			}
			if r, err := e.Repair(context.Background(), repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false)); err == nil && r.Applied {
				t.Fatal("repair through a linked quarantine")
			}
			if !exists(filepath.Join(dir, "stray")) || len(names(t, outside)) != 0 {
				t.Fatal("moved through a link", names(t, outside))
			}
		})
	}
}

// Concurrent identical repairs and Prepares: one move, every repair reports
// it, every Prepare after it proceeds or waits for the allowance. Run with
// -race.
func TestOperatorRepairConcurrentRace(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("r"))
	preparedPut(t, e, c, []byte("r"))
	dir := journalDir(root, c.TransferID)
	os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0600)
	q := repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false)
	var wg sync.WaitGroup
	plans := make(chan RepairEvidence, 8)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r, err := e.Repair(context.Background(), q)
			if err != nil || !r.Applied || !r.ValidFor(q) {
				t.Error("concurrent repair", err, r)
				return
			}
			plans <- *r.Plan
		}()
		go func(i int) {
			defer wg.Done()
			x := engineCommand(fmt.Sprintf("%x", i+2), []byte("x"))
			x.Name = fmt.Sprintf("x%d.bin", i)
			if _, err := e.Prepare(context.Background(), x); err != nil && !errors.Is(err, ErrCapacity) && !IsJournalRepair(err) {
				t.Error("prepare", err)
			}
		}(i)
	}
	wg.Wait()
	close(plans)
	var first *RepairEvidence
	for p := range plans {
		if first == nil {
			p := p
			first = &p
		} else if p != *first {
			t.Fatal("repairs disagree")
		}
	}
	if first == nil || exists(filepath.Join(dir, "stray")) {
		t.Fatal("not repaired")
	}
}

// The prune removes an operator-moved tree within its bounds, links
// unfollowed, and keeps a tree past them (reported), with a crash at every
// unlink resumed by the next sweep.
func TestOperatorRepairPruneBoundsAndCrash(t *testing.T) {
	build := func(t *testing.T, depth int) (*Engine, string, string, string) {
		e, root := engineFixture(t)
		outside := t.TempDir()
		secret := outsideSecret(t, outside)
		c := engineCommand("1", []byte("p"))
		preparedPut(t, e, c, []byte("p"))
		dir := journalDir(root, c.TransferID)
		p := filepath.Join(dir, "nested")
		for i := 0; i < depth; i++ {
			p = filepath.Join(p, "d")
		}
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		os.Symlink(secret, filepath.Join(p, "link"))
		mustRepair(t, e, repairOf(JournalFault{c.TransferID, "nested", JournalUnknownEntry}, repairRID, false))
		if _, err := e.Release(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		return e, root, filepath.Join(root, QuarantineDirectory, c.TransferID), secret
	}
	later := time.Now().Add(QuarantineRetention + time.Hour)
	t.Run("too_deep", func(t *testing.T) {
		e, _, q, secret := build(t, maxRepairDepth+1)
		var j *JournalError
		if err := e.Sweep(context.Background(), later); !errors.As(err, &j) || j.Kind != JournalQuarantine {
			t.Fatal("tree past the bound", err)
		}
		if !exists(filepath.Join(q, repairBase(RepairActionEntry, repairRID)+".json")) || !exists(secret) {
			t.Fatal("evidence or outside file lost")
		}
	})
	t.Run("crash", func(t *testing.T) {
		e, _, q, secret := build(t, 3)
		for i := 0; ; i++ {
			n := 0
			setFault(t, func(s string, _ int) (int, error) {
				if s == "prune:unlink" {
					if n == i {
						return -1, errStop
					}
					n++
				}
				return -1, nil
			})
			err := e.Sweep(context.Background(), later)
			fault = nil
			if err == nil {
				break
			}
			if !errors.Is(err, errStop) || i > 10 {
				t.Fatal(err)
			}
		}
		if err := e.Sweep(context.Background(), later); err != nil || exists(q) || !exists(secret) {
			t.Fatal("prune after crashes", err)
		}
	})
}

// An object already at the repair's quarantine name, without this repair's
// evidence, is never replaced: the move refuses and both objects stay.
func TestOperatorRepairNeverReplacesAQuarantineName(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("n"))
	preparedPut(t, e, c, []byte("n"))
	dir := journalDir(root, c.TransferID)
	if err := os.WriteFile(filepath.Join(dir, "stray"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(root, QuarantineDirectory, c.TransferID)
	if err := os.MkdirAll(q, 0700); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(q, repairBase(RepairActionEntry, repairRID))
	if err := os.WriteFile(planted, []byte("planted"), 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := e.Repair(context.Background(), repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false)); err == nil && r.Applied {
		t.Fatal("repair replaced an object at its quarantine name")
	}
	if got, err := os.ReadFile(planted); err != nil || string(got) != "planted" || !exists(filepath.Join(dir, "stray")) {
		t.Fatal("quarantine name replaced or entry moved", err)
	}
}

// A retry after a crash between the evidence and the move moves only the
// object its evidence recorded: a replaced entry is refused, not moved.
func TestOperatorRepairRetryRefusesAReplacedObject(t *testing.T) {
	e, root := engineFixture(t)
	c := engineCommand("1", []byte("o"))
	preparedPut(t, e, c, []byte("o"))
	stray := filepath.Join(journalDir(root, c.TransferID), "stray")
	if err := os.WriteFile(stray, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	q := repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false)
	setFault(t, func(s string, n int) (int, error) {
		if s == "repair:move" {
			return -1, errStop
		}
		return -1, nil
	})
	if _, err := e.Repair(context.Background(), q); err == nil {
		t.Fatal("crash not reached")
	}
	fault = nil
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stray, []byte("a different object"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := mustRepair(t, e, q); r.Refusal != RepairObjectMoved || r.Applied {
		t.Fatal("retry moved a replaced object", r)
	}
	if got, err := os.ReadFile(stray); err != nil || string(got) != "a different object" {
		t.Fatal("replaced object moved", err)
	}
}

// A dry run reports either a plan not yet recorded or one already applied;
// any other pairing is not a valid report.
func TestRepairReportDryRunBinding(t *testing.T) {
	f := JournalFault{strings.Repeat("1", 32), "stray", JournalUnknownEntry}
	q := repairOf(f, repairRID, true)
	plan := RepairEvidence{Version: RepairVersion, RepairID: repairRID, TransferID: f.TransferID, Entry: f.Entry, Kind: f.Kind, Action: RepairActionEntry, Object: "file", Mode: 0100600, Size: 1, Inode: 7}
	recorded := plan
	recorded.RecordedAt = time.Now().UTC()
	for _, tc := range []struct {
		plan    RepairEvidence
		applied bool
		valid   bool
	}{
		{plan, false, true},
		{recorded, true, true},
		{recorded, false, false},
		{plan, true, false},
	} {
		p := tc.plan
		if got := (RepairReport{Version: RepairVersion, Plan: &p, Applied: tc.applied}).ValidFor(q); got != tc.valid {
			t.Fatal("dry-run report", tc.applied, !p.RecordedAt.IsZero(), got)
		}
	}
}

// The prune removes an operator-moved object only while it is the one its
// evidence records: a replaced object keeps the transfer's quarantine and is
// reported.
func TestOperatorRepairPruneKeepsAReplacedObject(t *testing.T) {
	e, root := engineFixture(t)
	ctx := context.Background()
	c := engineCommand("1", []byte("p"))
	preparedPut(t, e, c, []byte("p"))
	if err := os.WriteFile(filepath.Join(journalDir(root, c.TransferID), "stray"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	mustRepair(t, e, repairOf(JournalFault{c.TransferID, "stray", JournalUnknownEntry}, repairRID, false))
	if _, err := e.Release(ctx, c); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, QuarantineDirectory, c.TransferID, repairBase(RepairActionEntry, repairRID))
	// Another object type under the same name. (A new file after the removal
	// can reuse the inode number.)
	if err := os.Remove(moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(moved, 0700); err != nil {
		t.Fatal(err)
	}
	var j *JournalError
	if err := e.Sweep(ctx, time.Now().Add(QuarantineRetention+time.Hour)); !errors.As(err, &j) || j.Kind != JournalUnknownEntry {
		t.Fatal("prune of a replaced object", err)
	}
	if !exists(moved) || !exists(moved+".json") {
		t.Fatal("replaced object or its evidence pruned")
	}
}
