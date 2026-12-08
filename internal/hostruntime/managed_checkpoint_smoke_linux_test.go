//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// This opt-in test owns one real VMM. Run only with the installed helper stopped,
// inside the explicitly owned agents-cloud-helper.service delegated unit.
// Guest probes deliberately use the backend transport: this is not a signed
// helper, CP dispatch, CLI or access-authority qualification.
func TestManagedCheckpointActualRAMContinuity(t *testing.T) {
	began := time.Now()
	phase := func(name string) {
		t.Logf("manager-only phase=%s elapsed=%s", name, time.Since(began).Round(time.Millisecond))
	}
	fail := func(err error) {
		t.Helper()
		var api *firecracker.APIError
		if errors.As(err, &api) {
			fault := api.Fault
			if len(fault) > 2048 {
				fault = fault[:2048]
			}
			t.Logf("local-lab Firecracker method=%s path=%s status=%d fault=%q", api.Method, api.Path, api.StatusCode, fault)
		}
		t.Fatal(err)
	}

	profile := os.Getenv("AGENTS_CLOUD_MANAGED_CHECKPOINT_PROFILE")
	if profile == "" {
		t.Skip("requires explicit protected lab profile and stopped helper")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	parent := os.Getenv("AGENTS_CLOUD_MANAGED_CHECKPOINT_ROOT")
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || trusted(parent, true) != nil {
		t.Fatal("protected explicit test parent required")
	}
	st, err := os.Lstat(parent)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("private test parent required")
	}
	p, err := LoadProfile(profile)
	if err != nil {
		fail(err)
	}
	work, err := os.MkdirTemp(parent, "managed-checkpoint-")
	if err != nil {
		fail(err)
	}
	// Journals and immutable artifacts intentionally remain for root inspection.
	t.Logf("retained owned workspace: %s", work)
	p.Workspace = work
	p.PersistentNetworkMode = "isolated_no_nic"
	p.RestrictedNetwork = false
	p.networkWorkspace = ""
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := PrepareDelegatedCgroups(ctx, p); err != nil {
		fail(err)
	}
	m, err := NewPersistentManager(ctx, p)
	if err != nil {
		fail(err)
	}
	closed := false
	defer func() {
		if !closed {
			if e := m.Close(); e != nil {
				t.Errorf("runtime cleanup: %v", e)
			}
		}
	}()
	randomHex := func(bytes int) string {
		t.Helper()
		b := make([]byte, bytes)
		if _, err := rand.Read(b); err != nil {
			fail(err)
		}
		return hex.EncodeToString(b)
	}
	id, hash := randomHex(16), randomHex(32)
	started, err := m.Start(ctx, id, hash)
	if err != nil {
		fail(err)
	}
	phase("source-started-ready")
	probe := func(script string) string {
		t.Helper()
		b, ok := m.session.(guestExecBackend)
		if !ok {
			t.Fatal("missing guest exec backend")
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, 15*time.Second)
		defer probeCancel()
		uid, gid := uint32(0), uint32(0)
		r, e := b.Exec(probeCtx, guestprotocol.Request{Version: 1, ID: "checkpoint-probe", Op: "exec", Exec: &guestprotocol.ExecRequest{Argv: []string{"/bin/sh", "-c", script}, UID: &uid, GID: &gid, Cwd: "/", Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, TimeoutMS: 10000, MaxOutputBytes: 4096}})
		if e != nil || r.Error != "" || r.Exec == nil {
			t.Fatalf("guest probe: %v %s", e, r.Error)
		}
		if r.Exec.ExitCode != 0 || r.Exec.TimedOut || r.Exec.Canceled || r.Exec.Truncated {
			t.Fatalf("guest probe failed: %+v", r.Exec)
		}
		return strings.TrimSpace(string(r.Exec.Stdout))
	}
	// The value lives in the shell variable, never restored from a file. /run is
	// merely an observation surface. systemd owns the process after Exec returns.
	probe(`set -e
 test "$(stat -f -c %T /run)" = tmpfs
 printf root-checkpoint > /checkpoint-root-marker
 printf data-checkpoint > /data/checkpoint-data-marker
 cat > /run/checkpoint-counter.sh <<'COUNTER'
n=100000
while :; do
 n=$((n+1))
 printf '%s %s\n' "$$" "$n" > /run/checkpoint-counter.next
 mv /run/checkpoint-counter.next /run/checkpoint-counter
 sleep 0.1
done
COUNTER
 chmod 0700 /run/checkpoint-counter.sh
 systemd-run --quiet --unit=checkpoint-counter /bin/sh /run/checkpoint-counter.sh
 sync`)
	type sample struct {
		pid, ticks string
		value      int64
	}
	sampleCounter := func() sample {
		t.Helper()
		out := probe(`set -- $(cat /run/checkpoint-counter); printf '%s %s ' "$1" "$2"; awk '{print $22}' /proc/$1/stat`)
		f := strings.Fields(out)
		if len(f) != 3 {
			t.Fatalf("counter sample %q", out)
		}
		n, e := strconv.ParseInt(f[1], 10, 64)
		if e != nil {
			t.Fatal(e)
		}
		return sample{f[0], f[2], n}
	}
	// Bounded initial readiness; absence is not a successful counter observation.
	probe(`i=0; while [ ! -s /run/checkpoint-counter ]; do i=$((i+1)); [ "$i" -lt 50 ] || exit 1; sleep 0.1; done`)
	before := sampleCounter()
	phase("counter-and-disk-markers-established")
	compat, err := CurrentCheckpointCompatibility(ctx, p)
	if err != nil {
		fail(err)
	}
	backend := m.session.(persistentCheckpointBackend)
	sourceIdentity, err := backend.CheckpointRuntimeIdentity(ctx)
	if err != nil {
		fail(err)
	}
	oldfd, err := unix.PidfdOpen(sourceIdentity.PID, 0)
	if err != nil {
		fail(err)
	}
	defer unix.Close(oldfd)
	shape := p.RuntimeShape()
	c := SuspendCommand{Version: 1, CheckpointID: randomHex(16), Source: checkpoint.Source{ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1, NodeID: "lab", NodeGenerationSHA256: hash, StartOperationID: id, StartCommandSHA256: hash, SuspendOperationID: randomHex(16), DiskOwnerOperationID: id, ArtifactPolicyID: "lab", NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(p), RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: p.Kernel.SHA256, RootFSSHA256: p.RootFS.SHA256, DataDiskSHA256: p.DataDisk.SHA256, InitrdSHA256: profileInitrdHash(p), FirecrackerSHA256: p.Firecracker.SHA256, JailerSHA256: p.Jailer.SHA256, GuestBootID: started.GuestBootID}, Compatibility: compat, Resources: shape, IssuedAt: time.Now().UTC()}
	phase("suspend-start")
	suspended, err := m.Suspend(ctx, c)
	if err != nil {
		fail(err)
	}
	phase("suspend-returned")
	if err = suspended.ValidateFor(c); err != nil {
		fail(err)
	}
	polls := []unix.PollFd{{Fd: int32(oldfd), Events: unix.POLLIN}}
	if n, e := unix.Poll(polls, 0); e != nil || n != 1 || polls[0].Revents&unix.POLLIN == 0 {
		t.Fatal("source not exited before resume", e)
	}
	if suspended.SourceExit.Runtime != sourceIdentity {
		t.Fatal("source exit identity mismatch")
	}
	store, err := checkpoint.OpenReader(filepath.Join(work, "checkpoint-artifacts"))
	if err != nil {
		fail(err)
	}
	defer store.Close()
	if _, err = store.Verify(ctx, c.CheckpointID, suspended.Manifest.SHA256()); err != nil {
		fail(err)
	}
	phase("source-exit-and-artifacts-verified")
	r := ResumeCommand{Version: 1, ProfileSHA256: profileHash(p), Manifest: suspended.Manifest, ManifestSHA256: suspended.Manifest.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: randomHex(16), MachineGeneration: 2, AssignmentID: randomHex(16), AssignmentEpoch: 1, NodeGenerationSHA256: hash}, CurrentCompatibility: compat, IssuedAt: time.Now().UTC()}
	phase("resume-start")
	resumed, err := m.Resume(ctx, r)
	if err != nil {
		fail(err)
	}
	phase("resume-returned")
	clockBefore := time.Now().Unix()
	guestClock, clockErr := strconv.ParseInt(probe("/bin/date +%s"), 10, 64)
	clockAfter := time.Now().Unix()
	if clockErr != nil || guestClock < clockBefore-3 || guestClock > clockAfter+3 {
		t.Fatalf("independent guest clock outside host interval: before=%d guest=%d after=%d parse=%v", clockBefore, guestClock, clockAfter, clockErr)
	}
	t.Logf("independent guest /bin/date clock proof: host_before=%d guest=%d host_after=%d tolerance_seconds=3", clockBefore, guestClock, clockAfter)
	phase("independent-guest-clock-verified")

	if err = resumed.ValidateFor(r); err != nil {
		fail(err)
	}
	if resumed.Status.GuestBootID != started.GuestBootID {
		t.Fatal("guest cold booted")
	}
	after := sampleCounter()
	deadline := time.Now().Add(5 * time.Second)
	for after.value <= before.value && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		after = sampleCounter()
	}
	if after.pid != before.pid || after.ticks != before.ticks || after.value <= before.value {
		t.Fatalf("RAM process continuity failed: %+v -> %+v", before, after)
	}
	if probe(`cat /checkpoint-root-marker; printf '\n'; cat /data/checkpoint-data-marker`) != "root-checkpoint\ndata-checkpoint" {
		t.Fatal("disk markers differ")
	}
	phase("ram-and-disk-continuity-verified")
	replay, err := m.Resume(ctx, r)
	if err != nil || replay.Runtime != resumed.Runtime || replay.CompletedAt != resumed.CompletedAt {
		t.Fatal("resume replay changed runtime", err)
	}
	if _, err = store.Verify(ctx, c.CheckpointID, r.ManifestSHA256); err != nil {
		t.Fatal("live backing changed", err)
	}
	newfd, err := unix.PidfdOpen(resumed.Runtime.PID, 0)
	if err != nil {
		fail(err)
	}
	defer unix.Close(newfd)
	if err = m.Close(); err != nil {
		fail(err)
	}
	closed = true
	phase("manager-closed")
	polls = []unix.PollFd{{Fd: int32(newfd), Events: unix.POLLIN}}
	if n, e := unix.Poll(polls, 0); e != nil || n != 1 || polls[0].Revents&unix.POLLIN == 0 {
		t.Fatal("resumed runtime remains", e)
	}
	if _, err = store.Verify(context.Background(), c.CheckpointID, r.ManifestSHA256); err != nil {
		t.Fatal("retained checkpoint changed", err)
	}
	t.Log(fmt.Sprintf("manager RAM continuity passed: guest_pid=%s before=%d after=%d; artifacts retained, CP/helper/CLI not exercised", before.pid, before.value, after.value))
}
