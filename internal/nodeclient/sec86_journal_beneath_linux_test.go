//go:build linux

package nodeclient

import (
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
