package nodeclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnrollmentRequiresDurableIdentity(t *testing.T) {
	for _, tc := range []struct {
		name              string
		directory, reopen bool
	}{
		{"file_sync_retry", false, false},
		{"directory_sync_retry", true, false},
		{"file_sync_reopen", false, true},
		{"directory_sync_reopen", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newRevocationCP(t)
			cp.cfg.ExpectedNodeID = revokedTestNode
			open := func() *Client {
				c, err := Open(cp.cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				return c
			}
			c := open()
			path := filepath.Join(cp.cfg.StateDirectory, "identity.json")
			before := readFile(t, path)
			defer clear(before)
			originalCSR := bytes.Clone(c.state.CSRPEM)
			published := c.terminalRelayCurrent(revokedTestNode)
			interrupted := errors.New("injected enrollment sync failure")
			journalSyncHook = func(f *os.File) error {
				if published() {
					t.Error("relay learned identity before enrollment sync")
				}
				info, err := f.Stat()
				if err != nil {
					return err
				}
				if info.IsDir() == tc.directory {
					return interrupted
				}
				return nil
			}
			t.Cleanup(func() { journalSyncHook = nil })
			err := c.EnsureEnrolled(t.Context())
			journalSyncHook = nil
			if !errors.Is(err, interrupted) {
				t.Fatalf("expected sync failure, got %v", err)
			}
			if published() || c.nodeID() != "" || len(c.state.CertificatePEM) != 0 {
				t.Fatal("failed enrollment left a usable in-memory identity")
			}
			if c.Heartbeat(t.Context()) == nil || cp.requests.Load() != 0 {
				t.Fatal("heartbeat attempted before successful enrollment")
			}
			after := readFile(t, path)
			defer clear(after)
			replaced := !bytes.Equal(before, after)
			if replaced != tc.directory {
				t.Fatal("unexpected identity replacement at failed barrier")
			}
			// A second call on this client must not succeed solely from memory.
			ticket := c.cfg.TicketFile
			c.cfg.TicketFile = filepath.Join(t.TempDir(), "absent")
			if err := c.EnsureEnrolled(t.Context()); !os.IsNotExist(err) {
				t.Fatal("failed enrollment bypassed bootstrap requirement", err)
			}
			c.cfg.TicketFile = ticket
			if tc.reopen {
				c.Close()
				if tc.directory {
					// The rename was visible. Reopening must validate the installed
					// identity even after bootstrap input has been removed.
					if err := os.Remove(cp.cfg.TicketFile); err != nil {
						t.Fatal(err)
					}
				}
				c = open()
			}
			if err := c.EnsureEnrolled(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(c.state.CSRPEM, originalCSR) || !c.terminalRelayCurrent(revokedTestNode)() {
				t.Fatal("retry failed to publish the original identity")
			}
			c.Close()
			if !tc.reopen || !tc.directory {
				if err := os.Remove(cp.cfg.TicketFile); err != nil {
					t.Fatal(err)
				}
			}
			c = open()
			if err := c.EnsureEnrolled(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := c.Heartbeat(t.Context()); err != nil || cp.requests.Load() != 1 || c.state.Sequence != 1 {
				t.Fatal("ticketless restart did not complete one authenticated heartbeat", err)
			}
		})
	}
}
