package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

// This backend must never be reached by admission-rejection tests. It does not
// simulate a successful pause, checkpoint, exit, or restored VMM.
type forbiddenCheckpointBackend struct {
	t     *testing.T
	calls int
}

func (b *forbiddenCheckpointBackend) called() {
	b.calls++
	b.t.Error("backend side effect before validated admission")
}
func (b *forbiddenCheckpointBackend) Inspect(context.Context) (Evidence, error) {
	b.called()
	return Evidence{}, ErrInvalid
}
func (b *forbiddenCheckpointBackend) Stop() error { b.called(); return ErrInvalid }
func (b *forbiddenCheckpointBackend) CaptureCheckpoint(context.Context, string, checkpoint.Compatibility) (*checkpointCapture, error) {
	b.called()
	return nil, ErrInvalid
}
func (b *forbiddenCheckpointBackend) CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error) {
	b.called()
	return checkpoint.RuntimeIdentity{}, ErrInvalid
}
func (b *forbiddenCheckpointBackend) CheckpointExit(context.Context) (checkpoint.RuntimeIdentity, error) {
	b.called()
	return checkpoint.RuntimeIdentity{}, ErrInvalid
}

func checkpointManagerFixture(t *testing.T) (*PersistentManager, SuspendCommand, ResumeCommand, *forbiddenCheckpointBackend) {
	t.Helper()
	c, _, r := checkpointCommandFixture()
	b := &forbiddenCheckpointBackend{t: t}
	p := Profile{Version: 1, Workspace: t.TempDir(), UID: 61001, GID: 61001, RuntimeProfile: &c.Resources, RuntimeProfileSHA256: c.Resources.SHA256(), Kernel: Artifact{SHA256: c.Source.KernelSHA256}, RootFS: Artifact{SHA256: c.Source.RootFSSHA256}, DataDisk: Artifact{SHA256: c.Source.DataDiskSHA256}, Firecracker: Artifact{SHA256: c.Source.FirecrackerSHA256}, Jailer: Artifact{SHA256: c.Source.JailerSHA256}}
	lock, e := os.CreateTemp(t.TempDir(), "owned-lock")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	c.Source.ProfileSHA256 = profileHash(p)
	r.ProfileSHA256 = profileHash(p)
	r.Manifest.Source = c.ManifestSource()
	r.ManifestSHA256 = r.Manifest.SHA256()
	m := &PersistentManager{ctx: context.Background(), p: p, lock: lock, session: b, active: PersistentStatus{State: "running", OperationID: c.Source.StartOperationID, CommandSHA256: c.Source.StartCommandSHA256, GuestBootID: c.Source.GuestBootID}}
	return m, c, r, b
}
func TestCheckpointManagerAdmissionBeforeFilesystemOrBackend(t *testing.T) {
	for _, mode := range []string{"missing lock", "closed", "service canceled", "request canceled"} {
		t.Run(mode, func(t *testing.T) {
			m, c, r, b := checkpointManagerFixture(t)
			ctx := context.Background()
			switch mode {
			case "missing lock":
				m.lock = nil
			case "closed":
				m.closed = true
			case "service canceled":
				x, cancel := context.WithCancel(ctx)
				cancel()
				m.ctx = x
			case "request canceled":
				x, cancel := context.WithCancel(ctx)
				cancel()
				ctx = x
			}
			if _, e := m.Suspend(ctx, c); e == nil {
				t.Fatal("suspend admitted")
			}
			if _, e := m.Resume(ctx, r); e == nil {
				t.Fatal("resume admitted")
			}
			entries, e := os.ReadDir(m.p.Workspace)
			if e != nil || len(entries) != 0 || b.calls != 0 {
				t.Fatal("early admission mutated workspace", e)
			}
		})
	}
}
func TestCheckpointManagerRejectsSourceBindingBeforeCapture(t *testing.T) {
	for name, mutate := range map[string]func(*SuspendCommand){
		"source generation": func(c *SuspendCommand) { c.Source.Generation = 2 },
		"disk owner":        func(c *SuspendCommand) { c.Source.DiskOwnerOperationID = strings.Repeat("f", 32) },
		"start":             func(c *SuspendCommand) { c.Source.StartOperationID = strings.Repeat("e", 32) },
		"command":           func(c *SuspendCommand) { c.Source.StartCommandSHA256 = strings.Repeat("e", 64) },
		"boot":              func(c *SuspendCommand) { c.Source.GuestBootID = "01234567-89ab-cdef-0123-456789abcdea" },
		"profile":           func(c *SuspendCommand) { c.Source.ProfileSHA256 = strings.Repeat("e", 64) },
		"kernel":            func(c *SuspendCommand) { c.Source.KernelSHA256 = strings.Repeat("e", 64) },
		"root":              func(c *SuspendCommand) { c.Source.RootFSSHA256 = strings.Repeat("e", 64) },
		"data":              func(c *SuspendCommand) { c.Source.DataDiskSHA256 = strings.Repeat("e", 64) },
		"firecracker":       func(c *SuspendCommand) { c.Source.FirecrackerSHA256 = strings.Repeat("e", 64) },
		"jailer":            func(c *SuspendCommand) { c.Source.JailerSHA256 = strings.Repeat("e", 64) },
		"initrd":            func(c *SuspendCommand) { c.Source.InitrdSHA256 = strings.Repeat("e", 64) },
		"network": func(c *SuspendCommand) {
			c.Source.NetworkMode = "restricted_ipv4_egress"
			c.Network = &checkpoint.NetworkSnapshot{AgentEpoch: strings.Repeat("a", 32), IfIndex: 2, Config: guestprotocol.NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5", MAC: "06:00:fc:00:01:02", GatewayMAC: "06:11:22:33:44:55"}}
		},
		"resources": func(c *SuspendCommand) { c.Resources.MemoryMiB++; c.Source.RuntimeProfileSHA256 = c.Resources.SHA256() },
	} {
		t.Run(name, func(t *testing.T) {
			m, c, _, b := checkpointManagerFixture(t)
			mutate(&c)
			if !c.Valid() {
				t.Fatal("test must exercise valid-but-foreign command")
			}
			if _, e := m.Suspend(context.Background(), c); !errors.Is(e, ErrProfileConflict) {
				t.Fatal("wrong rejection", e)
			}
			entries, e := os.ReadDir(filepath.Join(m.p.Workspace, "persistent-checkpoints"))
			if e != nil || len(entries) != 0 || b.calls != 0 {
				t.Fatal("foreign command persisted intent", e)
			}
		})
	}
}
func TestCheckpointManagerUncertainIntentNeverRepeatsCapture(t *testing.T) {
	m, c, _, b := checkpointManagerFixture(t)
	dir, e := checkpointDirectory(m.p.Workspace, "persistent-checkpoints")
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, c.Source.SuspendOperationID+".suspend-intent.json", c); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Suspend(context.Background(), c); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if b.calls != 0 || m.active.State != "running" {
		t.Fatal("uncertain retry touched runtime")
	}
}
func TestCheckpointManagerResumeWithoutSuspendReceiptNeverClaims(t *testing.T) {
	m, _, c, b := checkpointManagerFixture(t)
	m.active.State = "suspended"
	if _, e := m.Resume(context.Background(), c); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if b.calls != 0 {
		t.Fatal("missing receipt reached backend")
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-artifacts")); !os.IsNotExist(e) {
		t.Fatal("missing source receipt created artifact or claim state", e)
	}
}

// Shutdown is allowed to stop the exact owned backend but cannot convert an
// uncertain checkpoint into ordinary stopped lineage or release the lock.
type checkpointFenceBackend struct {
	forbiddenCheckpointBackend
	stops     int
	stopError error
}

func (b *checkpointFenceBackend) Stop() error { b.stops++; return b.stopError }
func TestCheckpointManagerUncertainShutdownPreservesFence(t *testing.T) {
	for _, failStop := range []bool{false, true} {
		t.Run(map[bool]string{false: "stopped", true: "stop failed"}[failStop], func(t *testing.T) {
			m, c, _, _ := checkpointManagerFixture(t)
			b := &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
			if failStop {
				b.stopError = errors.New("owned stop failed")
			}
			m.session = b
			m.active.State = "suspending"
			dir, e := checkpointDirectory(m.p.Workspace, "persistent-checkpoints")
			if e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(dir, c.Source.SuspendOperationID+".suspend-intent.json")
			if e = writeExclusive(dir, filepath.Base(name), c); e != nil {
				t.Fatal(e)
			}
			before, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			e = m.stopLocked()
			if !errors.Is(e, ErrRecoveryRequired) || b.stops != 1 || b.calls != 0 {
				t.Fatal("uncertain stop", e)
			}
			after, readErr := os.ReadFile(name)
			if readErr != nil || string(before) != string(after) || m.lock == nil {
				t.Fatal("intent or ownership lost", readErr)
			}
			if failStop && m.session == nil || !failStop && m.session != nil {
				t.Fatal("wrong process ownership retention")
			}
			if _, e = os.Stat(filepath.Join(m.p.Workspace, "persistent")); !os.IsNotExist(e) {
				t.Fatal("ordinary stopped lineage fabricated", e)
			}
			if m.active.State != "suspending" {
				t.Fatal("uncertainty promoted to terminal state")
			}
		})
	}
}

func TestCheckpointManagerShutdownFencesBeforeTrustingStore(t *testing.T) {
	for _, mode := range []string{"missing store", "corrupt manifest"} {
		t.Run(mode, func(t *testing.T) {
			m, _, c, _ := checkpointManagerFixture(t)
			home := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
			var e error
			if home == "" {
				home, e = os.UserHomeDir()
			}
			if e != nil {
				t.Fatal(e)
			}
			workspace, e := os.MkdirTemp(home, ".checkpoint-shutdown-test-")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { os.RemoveAll(workspace) })
			m.p.Workspace = workspace
			c.ProfileSHA256 = profileHash(m.p)
			c.Manifest.Source.ProfileSHA256 = profileHash(m.p)
			c.ManifestSHA256 = c.Manifest.SHA256()
			if !c.Valid() {
				t.Fatal("fixture resume command")
			}
			b := &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
			m.session = b
			m.active.State = "running"
			m.active.OperationID = c.Identity.OperationID
			m.active.CommandSHA256 = c.SHA256()
			dir, e := checkpointDirectory(workspace, "persistent-checkpoints")
			if e != nil {
				t.Fatal(e)
			}
			name := c.Identity.OperationID + ".resume-intent.json"
			if e = writeExclusive(dir, name, c); e != nil {
				t.Fatal(e)
			}
			before, e := os.ReadFile(filepath.Join(dir, name))
			if e != nil {
				t.Fatal(e)
			}
			if mode != "missing store" {
				root, e := checkpointDirectory(workspace, "checkpoint-artifacts")
				if e != nil {
					t.Fatal(e)
				}
				// Confirm that parent protection is valid, so the failure below concerns
				// checkpoint content rather than an unrelated unsafe temporary ancestor.
				store, e := checkpoint.OpenReader(root)
				if e != nil {
					t.Fatal(e)
				}
				store.Close()
				child := filepath.Join(root, c.Manifest.CheckpointID)
				if e = os.Mkdir(child, 0700); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(child, "manifest.json"), []byte("malformed"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e = m.stopLocked(); e == nil {
				t.Fatal("unreadable store reported success")
			}
			if b.stops != 1 || b.calls != 0 || m.session != nil || m.lock == nil {
				t.Fatal("owned process not fenced or claim released")
			}
			after, e := os.ReadFile(filepath.Join(dir, name))
			if e != nil || string(before) != string(after) {
				t.Fatal("resume intent changed", e)
			}
			if _, e = os.Stat(filepath.Join(workspace, "persistent")); !os.IsNotExist(e) {
				t.Fatal("fabricated normal stop", e)
			}
		})
	}
}
