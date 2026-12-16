package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A file sync failure leaves no marker. After a directory sync failure the
// renamed marker is visible to another process, without proving power safety.
func TestRevocationSyncFailureAcrossProcesses(t *testing.T) {
	if phase := os.Getenv("SHAPEBOX_TEST_REVOCATION_REOPEN"); phase != "" {
		var cfg Config
		if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
			t.Fatal(err)
		}
		c, err := Open(cfg)
		if phase == "local" {
			if c != nil || err != ErrNodeRevoked {
				t.Fatal("expected local revocation", err)
			}
			return
		}
		if phase != "redeliver" || err != nil {
			t.Fatal("restart without a marker", err)
		}
		defer c.Close()
		if err = c.EnsureEnrolled(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err = c.Heartbeat(t.Context()); err != ErrNodeRevoked || !c.Revoked() {
			t.Fatal("revocation not redelivered", err)
		}
		return
	}
	for _, phase := range []string{"file", "directory"} {
		t.Run(phase, func(t *testing.T) {
			cp := newRevocationCP(t)
			cp.cfg.ExpectedNodeID = revokedTestNode
			c := cp.enrolled(t)
			if err := os.Remove(cp.cfg.TicketFile); err != nil {
				t.Fatal(err)
			}
			cert, err := fingerprint(c.state.CertificatePEM)
			if err != nil {
				t.Fatal(err)
			}
			cp.set(answerWith(403, revokedBody))
			var sawFile, failed bool
			journalSyncHook = func(f *os.File) error {
				if strings.HasPrefix(filepath.Base(f.Name()), ".revoked-") {
					sawFile = true
					if phase == "file" {
						failed = true
						return syscall.EIO
					}
				}
				if sawFile && phase == "directory" && f.Name() == cp.cfg.StateDirectory {
					failed = true
					return syscall.EIO
				}
				return nil
			}
			t.Cleanup(func() { journalSyncHook = nil })
			err = c.Heartbeat(t.Context())
			journalSyncHook = nil
			if !failed || !errors.Is(err, syscall.EIO) || !errors.Is(err, ErrNodeRevoked) || Retryable(err) || !c.Revoked() {
				t.Fatal("failed marker write must stop client", err)
			}
			if !errors.Is(c.Heartbeat(t.Context()), ErrNodeRevoked) || !errors.Is(c.Rotate(t.Context()), ErrNodeRevoked) || cp.requests.Load() != 1 || c.state.Sequence != 1 {
				t.Fatal("revoked client continued work")
			}
			c.Close()
			if markerPresent(t, cp.cfg) != (phase == "directory") {
				t.Fatal("unexpected marker visibility")
			}
			cfg, err := json.Marshal(cp.cfg)
			if err != nil {
				t.Fatal(err)
			}
			restart := func(mode string) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRevocationSyncFailureAcrossProcesses$")
				cmd.Env = []string{"SHAPEBOX_TEST_REVOCATION_REOPEN=" + mode}
				cmd.Stdin = bytes.NewReader(cfg)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("restart %s: %v: %s", mode, err, out)
				}
			}
			want := int64(1)
			if phase == "file" {
				restart("redeliver")
				want++
			}
			marker, err := readRevocationMarker(cp.cfg.StateDirectory)
			if err != nil || marker == nil || marker.NodeID != revokedTestNode || marker.CertificateSHA256 != cert || marker.Path != "/v1/nodes/heartbeat" || cp.requests.Load() != want {
				t.Fatal("unexpected marker or delivery count", err, cp.requests.Load())
			}
			cp.set(heartbeatAccepted)
			identity := filepath.Join(cp.cfg.StateDirectory, "identity.json")
			before := readFile(t, identity)
			defer clear(before)
			restart("local")
			after := readFile(t, identity)
			defer clear(after)
			again, err := readRevocationMarker(cp.cfg.StateDirectory)
			if err != nil || again == nil || *again != *marker || !bytes.Equal(before, after) || cp.requests.Load() != want {
				t.Fatal("local restart changed state or contacted the server", err)
			}
		})
	}
}
