//go:build linux

package hostruntime

// SEC-90 slice 4 review: checks of the descriptor forms that the race,
// move-away and descriptor suites do not reach. The retirement readers
// and RetireExec still check the workspace's ancestors by path (trusted),
// as the path forms did; the history refuses a guest exec journal it
// cannot open; the terminal metadata check reads the result beside the
// terminal; and the job journal keeps its listing bound.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/guestexec"
)

func TestSEC90RetirementReadersCheckWorkspaceAncestors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := sec90Retired(t)
	st, err := os.Lstat(r.root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(r.root, st.Mode().Perm()|0o020); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.root, st.Mode().Perm()) })
	readers := []struct {
		name string
		run  func() error
	}{
		{"read", func() error { _, err := readExecRetirement(r.ws); return err }},
		{"fence", func() error { return execRetirementLifecycleFence(r.ws) }},
		{"history", func() error { return VerifyExecRetirementHistory(r.ws) }},
	}
	for _, reader := range readers {
		if err := reader.run(); !errors.Is(err, errUntrustedNamespace) {
			t.Errorf("%s below a group-writable ancestor: %v", reader.name, err)
		}
	}
	if err = os.Chmod(r.root, st.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	for _, reader := range readers {
		if err := reader.run(); err != nil {
			t.Errorf("%s restored: %v", reader.name, err)
		}
	}
}

// A first retirement below a group-writable ancestor refuses before it
// creates the guest exec journal, as execDirectory's trusted check did.
func TestSEC90RetirementChecksWorkspaceAncestorsBeforeJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := newSEC90Retirement(t)
	c, err := r.next()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(r.ws, "guest-exec"), filepath.Join(r.root, "guest-exec-away")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(r.root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(r.root, st.Mode().Perm()|0o020); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.root, st.Mode().Perm()) })
	if _, err = r.retire(c); !errors.Is(err, errUntrustedNamespace) {
		t.Errorf("retirement below a group-writable ancestor: %v", err)
	}
	if _, err = os.Lstat(filepath.Join(r.ws, "guest-exec")); !os.IsNotExist(err) {
		t.Errorf("the refused retirement created the guest exec journal: %v", err)
	}
}

// VerifyExecRetirementHistory refuses a guest exec journal that is not a
// directory it can open, as the path form's Lstat of each record did.
func TestSEC90RetirementHistoryRefusesUnopenableGuestExec(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := sec90Retired(t)
	execs := filepath.Join(r.ws, "guest-exec")
	if err := VerifyExecRetirementHistory(r.ws); err != nil {
		t.Fatalf("history: %v", err)
	}
	if err := os.Rename(execs, filepath.Join(r.root, "guest-exec-away")); err != nil {
		t.Fatal(err)
	}
	for _, plant := range []struct {
		name string
		make func() error
	}{
		{"file", func() error { return os.WriteFile(execs, nil, 0o600) }},
		{"symlink", func() error { return os.Symlink(filepath.Join(r.root, "guest-exec-away"), execs) }},
	} {
		if err := plant.make(); err != nil {
			t.Fatal(err)
		}
		if err := VerifyExecRetirementHistory(r.ws); !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("history with guest-exec a %s: %v", plant.name, err)
		}
		if err := os.Remove(execs); err != nil {
			t.Fatal(err)
		}
	}
}

// The job journal refuses more than twice guestJobLimit entries before it
// reads or removes any.
func TestSEC90JobJournalKeepsListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	j := newSEC90Jobs(t)
	for n := range guestJobLimit * 2 {
		if err := j.plantExpired(sec90ID(8000000 + n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.observeAbsent(); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("observe over %d entries: %v", guestJobLimit*2+1, err)
	}
	names, err := listJournalAt(j.jobs, guestJobLimit*2+2)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != guestJobLimit*2+1 {
		t.Errorf("the refused inventory changed the journal: %d entries", len(names))
	}
}

// VerifyExecTerminalMetadata still checks the result beside the terminal
// against the terminal's result digest when the result is present.
func TestSEC90TerminalMetadataChecksResult(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := newSEC90Retirement(t)
	id := sec90ID(8100000)
	if _, err := r.plant(id); err != nil {
		t.Fatal(err)
	}
	terminal := filepath.Join(r.ws, "guest-exec", id+".terminal.json")
	if err := VerifyExecTerminalMetadata(terminal); err != nil {
		t.Fatalf("terminal metadata: %v", err)
	}
	var result guestexec.Result
	if err := execReadAt(r.execs, id+".result.json", &result); err != nil {
		t.Fatal(err)
	}
	one := 1
	result.ExitCode = &one
	if err := unlinkJournalAt(r.execs, id+".result.json"); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveAt(r.execs, id+".result.json", result); err != nil {
		t.Fatal(err)
	}
	if err := VerifyExecTerminalMetadata(terminal); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("terminal metadata beside a result of another digest: %v", err)
	}
}
