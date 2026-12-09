//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// SEC-90 slice 3 review (rv998b): the CKP-10 S2 damage fence, adapted to the
// held-descriptor journal by the #995 merge, reads its projection and
// publishes its receipt below the one journal descriptor it opened, with
// writeExclusive's durable order, and the resume fence checks the receipt
// below the descriptor the resume holds.

// sec90DamageFenceFixture is a fenceable (D1) capture and its fence command.
func sec90DamageFenceFixture(t *testing.T) (damageFenceFixture, CheckpointDamageFenceCommand) {
	t.Helper()
	f := newDamageFenceFixture(t, false)
	changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.MemoryFileName))
	cmd := f.fenceCommand(t)
	if !cmd.Valid() {
		t.Fatal("invalid fence command")
	}
	return f, cmd
}

// The fence moves its journal away right after opening it. "replaced" puts
// a copy of every record at the path, "missing" leaves the path empty. The
// projection must come from, and the receipt land in, the opened journal.
func TestSEC90DamageFenceWritesBelowHeldJournal(t *testing.T) {
	for _, replace := range []bool{true, false} {
		name := "missing"
		if replace {
			name = "replaced"
		}
		t.Run(name, func(t *testing.T) {
			f, cmd := sec90DamageFenceFixture(t)
			path := f.journal()
			receipt := f.resume.Identity.OperationID + checkpointDamageFenceSuffix
			moved := sec90OnJournalOpenBy(t, filepath.Dir(path), replace, "(*PersistentManager).fenceCheckpointDamageReceipt")
			out, e := f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, nil)
			if e != nil || out.Replayed() || !out.Result.ValidFor(cmd) {
				t.Fatal("fence", e)
			}
			if !sec90Present(t, filepath.Join(moved, receipt)) {
				t.Fatal("the receipt is not in the journal the fence opened")
			}
			if sec90Present(t, filepath.Join(path, receipt)) {
				t.Fatal("the fence wrote its receipt into the journal now at the path")
			}
			if !replace && sec90Present(t, path) {
				t.Fatal("the fence created a journal at the path")
			}
		})
	}
}

// The receipt is published as writeExclusive published it before the
// merge: exclusive create, write, file fsync, then the journal's directory
// fsync on the opened journal, all before "receipt_published".
func TestSEC90DamageFenceReceiptDurableOrder(t *testing.T) {
	f, cmd := sec90DamageFenceFixture(t)
	receipt := f.resume.Identity.OperationID + checkpointDamageFenceSuffix
	journal, e := os.Stat(f.journal())
	if e != nil {
		t.Fatal(e)
	}
	stamped, dirFD := false, -1
	var trace []string
	durableHook = func(op durableOp) error {
		if stamped && op.Done {
			trace = append(trace, op.Kind+" "+op.Label)
			if op.Kind == "dirfsync" {
				dirFD = op.FD
				var st syscall.Stat_t
				js := journal.Sys().(*syscall.Stat_t)
				if err := syscall.Fstat(op.FD, &st); err != nil || st.Dev != js.Dev || st.Ino != js.Ino {
					t.Errorf("the receipt's directory fsync is not on the journal (%v)", err)
				}
			}
		}
		return nil
	}
	t.Cleanup(func() { durableHook = nil })
	hook := func(stage string) error {
		switch stage {
		case "completion_stamped":
			stamped = true
		case "receipt_published":
			stamped = false
			trace = append(trace, "published")
		}
		return nil
	}
	if _, e = f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, hook); e != nil {
		t.Fatal("fence", e)
	}
	want := []string{"create exclusive:" + receipt, "write exclusive:" + receipt, "fsync exclusive:" + receipt, "dirfsync dir:" + checkpointJournalName, "published"}
	if strings.Join(trace, "\n") != strings.Join(want, "\n") || dirFD < 0 {
		t.Fatalf("durable order:\n%s\nwant:\n%s", strings.Join(trace, "\n"), strings.Join(want, "\n"))
	}
}

// The lost-response lookup and the probe stay read-only: after a fence,
// neither changes any entry of the workspace.
func TestSEC90DamageFenceLookupWritesNothing(t *testing.T) {
	f, cmd := sec90DamageFenceFixture(t)
	ctx := context.Background()
	if _, e := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil); e != nil {
		t.Fatal("fence", e)
	}
	before := strictDamageTree(t, f.root)
	if _, ok, e := f.fleet.LookupCheckpointDamageFence(ctx, cmd); e != nil || !ok {
		t.Fatal("lookup", e)
	}
	if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); e != nil {
		t.Fatal("probe", e)
	}
	after := strictDamageTree(t, f.root)
	if len(after) != len(before) {
		t.Fatalf("the lookup changed the workspace:\n%v\n%v", before, after)
	}
	for i := range after {
		if after[i] != before[i] && !strings.HasSuffix(after[i].path, ".lock") {
			t.Fatalf("the lookup changed %s", after[i].path)
		}
	}
}

// The resume fence reads the damage receipt below the journal the resume
// holds: a receipt moved away with the held journal still fences, and a
// receipt planted in a journal now at the path does not.
func TestSEC90ResumeFenceChecksDamageReceiptBelowHeldJournal(t *testing.T) {
	for _, fenced := range []bool{true, false} {
		name := "planted-at-path"
		if fenced {
			name = "held-journal-fenced"
		}
		t.Run(name, func(t *testing.T) {
			f, cmd := sec90DamageFenceFixture(t)
			receipt := f.resume.Identity.OperationID + checkpointDamageFenceSuffix
			if fenced {
				if _, e := f.fleet.fenceCheckpointDamageReceipt(context.Background(), cmd, f.sameBoot, nil); e != nil {
					t.Fatal("fence", e)
				}
			}
			path := f.journal()
			j, e := openCheckpointJournal(filepath.Dir(path))
			if e != nil || !j.exists() {
				t.Fatal("open", e)
			}
			defer j.Close()
			files := map[string]string{}
			entries, e := os.ReadDir(path)
			if e != nil {
				t.Fatal(e)
			}
			for _, d := range entries {
				if d.Name() == receipt {
					continue
				}
				raw, e := os.ReadFile(filepath.Join(path, d.Name()))
				if e != nil {
					t.Fatal(e)
				}
				files[d.Name()] = string(raw)
			}
			if !fenced {
				files[receipt] = "{}"
			}
			sec90MoveAway(t, path, true, files)
			e = checkpointResumeFenceIn(j, f.resume.Identity.OperationID)
			if fenced && !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("the held journal's damage receipt did not fence", e)
			}
			if !fenced && e != nil {
				t.Fatal("a receipt in the journal now at the path fenced", e)
			}
		})
	}
}

// A probe or lookup of an owner whose journal is absent refuses and does not
// create the journal: the read-only projection opens, it never ensures.
func TestSEC90DamageProjectionAbsentJournalStaysAbsent(t *testing.T) {
	f, cmd := sec90DamageFenceFixture(t)
	ctx := context.Background()
	path := f.journal()
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	if _, e := f.fleet.ProbeCheckpointDamage(ctx, damageProbeFor(f.resume)); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("probe of an owner without a journal", e)
	}
	if _, _, e := f.fleet.LookupCheckpointDamageFence(ctx, cmd); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("lookup of an owner without a journal", e)
	}
	if sec90Present(t, path) {
		t.Fatal("a read-only damage projection created the journal")
	}
}
