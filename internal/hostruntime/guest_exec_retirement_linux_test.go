//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
)

func TestGuestExecRetirementDurableFloorAndPartialReplay(t *testing.T) {
	m, b, c, signer := execFixture(t)
	now := time.Now().UTC()
	c.IssuedAt = now.Add(-time.Hour)
	c.ExpiresAt = c.IssuedAt.Add(5 * time.Minute)
	c.RequestWindowUnix = c.IssuedAt.Unix()
	hash, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	in := guestExecIntent{Version: 2, ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: c.IssuedAt, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
	exit := 0
	r := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &exit, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second), Stdout: []byte("private")}
	if e = writeExclusive(dir, c.ExecID+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, c.ExecID+".result.json", r); e != nil {
		t.Fatal(e)
	}
	if e = preserveExecTerminal(dir, in); e != nil {
		t.Fatal(e)
	}
	rh, _ := guestexec.ResultSHA256(r)
	entry := guestexec.RetirementEntry{ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, RequestWindowUnix: c.RequestWindowUnix, ExpiresAt: c.ExpiresAt, ResultSHA256: rh, Status: "completed"}
	command := guestexec.RetirementCommand{Version: 1, RetirementID: c.ExecID, OwnerOperationID: c.StartOperationID, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: now.Add(-30 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
	pending := &execRetirementState{Version: 1, Command: command}
	if e = writeExecRetirement(m.p.Workspace, nil, pending); e != nil {
		t.Fatal(e)
	}
	// Simulate interruption after durable fence and first unlink.
	if e = os.Remove(filepath.Join(dir, c.ExecID+".result.json")); e != nil {
		t.Fatal(e)
	}
	ch, _ := command.SHA256()
	grant, e := signer.SignExecRetirement(ch, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := m.RetireExec(context.Background(), command, grant, signer.PublicKey())
	if e != nil || receipt.ValidateFor(command) != nil {
		t.Fatal(receipt, e)
	}
	again, e := m.RetireExec(context.Background(), command, grant, signer.PublicKey())
	if e != nil || again != receipt {
		t.Fatal("lost reply", e)
	}
	files, e := os.ReadDir(dir)
	if e != nil || len(files) != 0 {
		t.Fatal("not retired", files, e)
	}
	if _, e = m.Exec(context.Background(), c, execGrant(t, c, signer), signer.PublicKey()); e == nil || b.calls != 0 {
		t.Fatal("retired execution replayed", e, b.calls)
	}
	foreign := command
	foreign.Sequence++
	if _, e = m.RetireExec(context.Background(), foreign, grant, signer.PublicKey()); e == nil {
		t.Fatal("foreign replay")
	}
}

func TestGuestExecRetirementNeverCollectsUnknownOrLegacy(t *testing.T) {
	m, _, c, _ := execFixture(t)
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := c.SHA256()
	in := guestExecIntent{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: c.IssuedAt, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime)}
	if e = writeExclusive(dir, c.ExecID+".intent.json", in); e != nil {
		t.Fatal(e)
	}
	if e = preserveExecTerminal(dir, in); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, c.ExecID+".terminal.json")); !os.IsNotExist(e) {
		t.Fatal("legacy terminal")
	}
	in.Version = 2
	in.RequestWindowUnix = c.IssuedAt.Unix()
	r := guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "unknown", ErrorCode: "transport_lost", StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
	if e = writeExclusive(dir, c.ExecID+".result.json", r); e != nil {
		t.Fatal(e)
	}
	if e = preserveExecTerminal(dir, in); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dir, c.ExecID+".terminal.json")); !os.IsNotExist(e) {
		t.Fatal("unknown terminal")
	}
}

func TestGuestExecRetirementRepeatedBatchesBoundOwnerJournal(t *testing.T) {
	m, _, base, signer := execFixture(t)
	now := time.Now().UTC()
	issued := now.Add(-time.Hour)
	dir, e := execDirectory(m.p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	total := 0
	for batch := 0; batch < 17; batch++ {
		entries := make([]guestexec.RetirementEntry, 0, 64)
		for n := 0; n < 64; n++ {
			total++
			id := fmt.Sprintf("%032x", total)
			c := base
			c.ExecID = id
			c.RequestWindowUnix = issued.Unix()
			c.IssuedAt = issued
			c.ExpiresAt = issued.Add(5 * time.Minute)
			hash, _ := c.SHA256()
			in := guestExecIntent{Version: 2, ExecID: id, CommandSHA256: hash, StartOperationID: c.StartOperationID, StartedAt: issued, RetainUntil: c.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: c.RequestWindowUnix}
			zero := 0
			r := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &zero, StartedAt: issued, CompletedAt: issued.Add(time.Second)}
			if e = writeExclusive(dir, id+".intent.json", in); e != nil {
				t.Fatal(e)
			}
			if e = writeExclusive(dir, id+".result.json", r); e != nil {
				t.Fatal(e)
			}
			if e = preserveExecTerminal(dir, in); e != nil {
				t.Fatal(e)
			}
			rh, _ := guestexec.ResultSHA256(r)
			entries = append(entries, guestexec.RetirementEntry{ExecID: id, CommandSHA256: hash, StartOperationID: c.StartOperationID, RequestWindowUnix: c.RequestWindowUnix, ExpiresAt: c.ExpiresAt, ResultSHA256: rh, Status: "completed"})
		}
		command := guestexec.RetirementCommand{Version: 1, RetirementID: fmt.Sprintf("%032x", batch+1), OwnerOperationID: base.StartOperationID, NodeID: base.NodeID, NodeGenerationSHA256: base.NodeGenerationSHA256, Sequence: uint64(batch + 1), RetiredBefore: uint64(batch * 64), RejectThroughUnix: now.Add(-30 * time.Minute).Unix(), Entries: entries}
		hash, _ := command.SHA256()
		grant, e := signer.SignExecRetirement(hash, command.NodeID, command.NodeGenerationSHA256, command.OwnerOperationID, command.RetirementID, time.Now().UTC())
		if e != nil {
			t.Fatal(e)
		}
		receipt, e := m.RetireExec(context.Background(), command, grant, signer.PublicKey())
		if e != nil || receipt.RetiredCount != uint64(total) {
			t.Fatal(batch, receipt.RetiredCount, total, e)
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 0 {
			t.Fatal("unbounded journal", batch, len(files), e)
		}
		state, e := os.ReadDir(filepath.Join(m.p.Workspace, "exec-retirement"))
		if e != nil || len(state) != 1 {
			t.Fatal("unbounded metadata", e)
		}
	}
	if total <= guestExecLimit {
		t.Fatal(total)
	}
}

func TestGuestExecRetirementRejectsPrematureFloor(t *testing.T) {
	m, _, c, s := execFixture(t)
	state := retirementStateFixture()
	state.Command.OwnerOperationID = c.StartOperationID
	state.Command.NodeID = c.NodeID
	state.Command.NodeGenerationSHA256 = c.NodeGenerationSHA256
	state.Command.RejectThroughUnix = time.Now().Unix()
	state.Command.Entries[0].RequestWindowUnix = time.Now().Add(-time.Hour).Unix()
	state.Command.Entries[0].ExpiresAt = time.Now().Add(-55 * time.Minute)
	hash, e := state.Command.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.SignExecRetirement(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, state.Command.RetirementID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.RetireExec(context.Background(), state.Command, g, s.PublicKey()); e == nil {
		t.Fatal("premature floor accepted")
	}
	if _, e = os.Lstat(filepath.Join(m.p.Workspace, "exec-retirement")); !os.IsNotExist(e) {
		t.Fatal("premature floor persisted")
	}
}

func TestGuestExecRetirementMissingStateFailsClosed(t *testing.T) {
	m, _, _, _ := execFixture(t)
	dir := filepath.Join(m.p.Workspace, "exec-retirement")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := readExecRetirement(m.p.Workspace); e == nil {
		t.Fatal("empty existing directory resets floor")
	}
	for _, name := range []string{"unexpected1", "unexpected2", "unexpected3"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := readExecRetirement(m.p.Workspace); e == nil {
		t.Fatal("unbounded/foreign inventory accepted")
	}
}
func TestGuestExecRetirementReplayCompletesRenameDurability(t *testing.T) {
	m, _, _, _ := execFixture(t)
	pending := retirementStateFixture()
	if e := writeExecRetirement(m.p.Workspace, nil, pending); e != nil {
		t.Fatal(e)
	}
	done := *pending
	hash, _ := pending.Command.SHA256()
	done.Receipt = &guestexec.RetirementReceipt{RetiredCount: 1, Version: 1, RetirementID: pending.Command.RetirementID, CommandSHA256: hash, OwnerOperationID: pending.Command.OwnerOperationID, Sequence: pending.Command.Sequence, RejectThroughUnix: pending.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	dir := filepath.Join(m.p.Workspace, "exec-retirement")
	injected := errors.New("injected directory fsync failure")
	if e := writeExecRetirementWithSync(m.p.Workspace, pending, &done, func(f *os.File) error {
		if f.Name() == dir {
			return injected
		}
		return syncJournalDir(f)
	}); !errors.Is(e, injected) {
		t.Fatal("missing injected failure", e)
	}
	if _, e := readExecRetirementWithSync(m.p.Workspace, func(*os.File) error { return injected }); !errors.Is(e, injected) {
		t.Fatal("replay success before durability", e)
	}
	calls := 0
	state, e := readExecRetirementWithSync(m.p.Workspace, func(f *os.File) error {
		if f.Name() == dir {
			calls++
		}
		return syncJournalDir(f)
	})
	if e != nil || state.Receipt == nil || calls != 1 {
		t.Fatal("replay did not finish durability", calls, e)
	}
}
