//go:build linux

package nodeclient

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// SEC-86: the journal directory is opened with RESOLVE_NO_SYMLINKS, not only
// RESOLVE_BENEATH. The stop outbox is exchanged, while it is read, with a
// relative symlink to a copy that holds the stop record and stays beneath the
// state directory (RESOLVE_BENEATH alone would follow it); the genuine outbox
// is empty. No read may return the copy's record.
func TestSEC86StopOutboxRefusesSymlinkBeneathState(t *testing.T) {
	c := sec65Client(t)
	command := testAssignedCommand()
	s := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: strings.Repeat("d", 32)}
	if err := c.saveStop(s); err != nil {
		t.Fatal(err)
	}
	state := c.cfg.StateDirectory
	dir := filepath.Join(state, "runtime-stops")
	if err := os.Rename(dir, filepath.Join(state, "runtime-stops-copy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(state), "alt")
	if err := os.Symlink("runtime-stops-copy", alt); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.readStop(command); err != nil || ok {
		t.Fatalf("control: %v %v", ok, err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if _, ok, err := c.readStop(command); err == nil && ok {
			return "read the copy's stop record through a symlink beneath the state directory"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-86: the checks commandDirectorySafe made by path are made on the
// descriptors. Each journal reader refuses a journal directory that is not
// mode 0700 or not owned by the agent, and a state directory owned by another
// user, with its typed refusal; the restored tree reads again.
func TestSEC86JournalDirectoryChecksOnDescriptor(t *testing.T) {
	for _, r := range sec65NodeReaders() {
		t.Run(r.Name, func(t *testing.T) {
			fx := r.Build(t)
			journal := filepath.Dir(fx.Target)
			if err := fx.Read(); err != nil {
				t.Fatalf("control: %v", err)
			}
			unsafe := []error{errUnsafeCommandInbox}
			if r.Name == "qualification-history" {
				unsafe = []error{errUnsafeQualificationDirectory}
			}
			type change struct {
				name    string
				apply   func() error
				restore func() error
				want    []error
			}
			changes := []change{
				{"journal-mode-0750", func() error { return os.Chmod(journal, 0o750) }, func() error { return os.Chmod(journal, 0o700) }, unsafe},
				{"journal-mode-0711", func() error { return os.Chmod(journal, 0o711) }, func() error { return os.Chmod(journal, 0o700) }, unsafe},
			}
			if os.Geteuid() == 0 {
				uid := os.Geteuid()
				changes = append(changes,
					change{"journal-foreign-owner", func() error { return os.Lchown(journal, 65534, -1) }, func() error { return os.Lchown(journal, uid, -1) }, unsafe},
					change{"state-foreign-owner", func() error { return os.Lchown(fx.Root, 65534, -1) }, func() error { return os.Lchown(fx.Root, uid, -1) }, []error{errUnsafeStateDirectory}},
				)
			}
			for _, c := range changes {
				if err := c.apply(); err != nil {
					t.Fatal(err)
				}
				err := fx.Read()
				if e := c.restore(); e != nil {
					t.Fatal(e)
				}
				refused := false
				for _, want := range c.want {
					refused = refused || errors.Is(err, want)
				}
				if !refused {
					t.Errorf("%s: %v, want %v", c.name, err, c.want)
				}
				if err := fx.Read(); err != nil {
					t.Errorf("%s restored: %v", c.name, err)
				}
			}
		})
	}
}
