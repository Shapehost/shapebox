package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func transitionProbeFixture(t *testing.T) (*PersistentManager, CheckpointTransitionProbe) {
	t.Helper()
	_, prepared := ownershipFixture(t)
	p, s, o, put := transitionProjectionFixture(t, filepath.Join(t.TempDir(), "owner"), "fleet-runtime-identity")
	runtime := checkpointRuntimeFixture(o.Resume.OperationID, o.Resume.CommandSHA256, s.Manifest.Compatibility.HostBootID)
	o.Phase = "transition_running"
	o.Revision++
	o.Runtime = &runtime
	put(o)
	prepared.OperationID = o.Resume.OperationID
	prepared.CommandSHA256 = o.Resume.CommandSHA256
	prepared.ProfileSHA256 = profileHash(p)
	prepared.RuntimeProfileSHA256 = p.RuntimeShape().SHA256()
	prepared.RuntimeUID = p.UID
	prepared.RuntimeGID = p.GID
	prepared.BootID = runtime.HostBootID
	prepared.Cgroup = ObjectIdentity{runtime.CgroupDevice, runtime.CgroupInode}
	if err := writePersistentPrepared(p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	hash, _ := prepared.SHA256()
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	if err := writePersistentLaunched(p.Workspace, prepared, launch); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	q := CheckpointTransitionProbe{Version: 1, ChallengeID: strings.Repeat("0", 32), Manifest: s.Manifest, Ownership: o, IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	if !q.Valid() {
		t.Fatal("invalid probe fixture")
	}
	return &PersistentManager{ctx: context.Background(), p: p}, q
}
func TestTransitionProbeExactReadOnlyObservation(t *testing.T) {
	m, q := transitionProbeFixture(t)
	before := probeTree(t, m.p.Workspace)
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	result, err := m.probeCheckpointTransitionRecovery(context.Background(), q, func(_ context.Context, _ Profile, p PersistentOwnership, l LaunchedOwnership) error {
		calls++
		if p.OperationID != q.Ownership.Resume.OperationID || l.Process.PID != q.Ownership.Runtime.PID {
			t.Fatal("wrong runtime")
		}
		return nil
	})
	if err != nil || !result.ValidFor(q) || calls != 1 {
		t.Fatal("probe", err, calls)
	}
	if !reflect.DeepEqual(before, probeTree(t, m.p.Workspace)) {
		t.Fatal("probe changed files")
	}
	after, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || !after.active || after.diskMiB != g.diskMiB {
		t.Fatal("observation released debt", err)
	}
	if _, err := readCheckpointProjection(context.Background(), m.p); err == nil {
		t.Fatal("probe enabled legacy execution")
	}
	altered := q
	altered.Ownership.Transition.EvidenceSHA256 = strings.Repeat("f", 64)
	if result.ValidFor(altered) {
		t.Fatal("result accepted different evidence")
	}
}
func TestTransitionProbeRefusesUncertainRuntime(t *testing.T) {
	for _, kind := range []string{"live-or-reused-pid", "missing-cgroup", "old-boot", "start-ticks", "expired", "cancel", "shutdown", "changed-owner", "prepared-profile", "unlaunched"} {
		t.Run(kind, func(t *testing.T) {
			m, q := transitionProbeFixture(t)
			ctx := context.Background()
			validate := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
			switch kind {
			case "live-or-reused-pid", "missing-cgroup":
				validate = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
					return ErrRecoveryRequired
				}
			case "old-boot":
				q.Ownership.Runtime.HostBootID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
			case "start-ticks":
				q.Ownership.Runtime.StartTicks++
			case "expired":
				q.IssuedAt = time.Now().UTC().Add(-time.Minute)
				q.ExpiresAt = q.IssuedAt.Add(25 * time.Second)
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				validate = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
			case "shutdown":
				dir := filepath.Join(m.p.Workspace, "persistent-shutdown")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, q.Ownership.Resume.OperationID+".intent.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-owner":
				q.Ownership.Transition.EvidenceSHA256 = strings.Repeat("f", 64)
			case "prepared-profile":
				m.p.RuntimeProfileSHA256 = strings.Repeat("f", 64)
			case "unlaunched":
				q.Ownership.Runtime = nil
				q.Ownership.Phase = "transition_claimed"
				q.Ownership.Revision--
			}
			before := probeTree(t, m.p.Workspace)
			if _, err := m.probeCheckpointTransitionRecovery(ctx, q, validate); err == nil {
				t.Fatal("unsafe observation accepted")
			}
			if !reflect.DeepEqual(before, probeTree(t, m.p.Workspace)) {
				t.Fatal("refusal changed files")
			}
		})
	}
}

func TestTransitionProbeRechecksOwnerAfterSlowVerification(t *testing.T) {
	m, q := transitionProbeFixture(t)
	validate := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		changed := q.Ownership
		changed.Transition.EvidenceSHA256 = strings.Repeat("f", 64)
		raw, err := json.Marshal(changed)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", q.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600)
	}
	if _, err := m.probeCheckpointTransitionRecovery(context.Background(), q, validate); err == nil {
		t.Fatal("accepted owner changed during verification")
	}
}

var errInspectorReleased = errors.New("inspector released")

// TestTransitionProbeBoundsSlowInspectorByExpiry proves the signed expiry, not
// the caller context, bounds a slow inspector. It runs in a synctest bubble: the
// fake clock does not move while the probe reads its journals, so host load can
// no longer spend the window before the inspector is reached (a 150 ms wall-clock
// window did under load, TST-148), and it reaches ExpiresAt exactly once the
// inspector blocks.
func TestTransitionProbeBoundsSlowInspectorByExpiry(t *testing.T) {
	for _, mode := range []string{"honours-context", "ignores-context"} {
		t.Run(mode, func(t *testing.T) {
			m, q := transitionProbeFixture(t)
			synctest.Test(t, func(t *testing.T) {
				// Bubble time starts at 2000-01-01; move it to the fixture's issue time.
				time.Sleep(q.IssuedAt.Sub(time.Now()))
				if !time.Now().Equal(q.IssuedAt) || !q.ValidAt(time.Now()) {
					t.Fatal("bubble clock not at probe issue time", time.Now(), q.IssuedAt)
				}
				entered := false
				result, err := m.probeCheckpointTransitionRecovery(context.Background(), q, func(ctx context.Context, _ Profile, _ PersistentOwnership, _ LaunchedOwnership) error {
					entered = true
					if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(q.ExpiresAt) {
						t.Fatal("missing request deadline", deadline, ok)
					}
					if mode == "ignores-context" {
						// An inspector stuck in an uninterruptible call returns
						// success only after the window closed.
						time.Sleep(time.Until(q.ExpiresAt) + time.Second)
						return nil
					}
					<-ctx.Done()
					if !time.Now().Equal(q.ExpiresAt) {
						t.Fatal("inspector released before expiry", time.Now(), q.ExpiresAt)
					}
					return fmt.Errorf("%w: %w", errInspectorReleased, ctx.Err())
				})
				if !entered || err == nil || result.ValidFor(q) {
					t.Fatal("unbounded inspector", entered, err)
				}
				// The refusal must be the inspector's own, released by the deadline.
				if mode == "honours-context" && (!errors.Is(err, errInspectorReleased) || !errors.Is(err, context.DeadlineExceeded)) {
					t.Fatal("inspector not ended by the expiry deadline", err)
				}
			})
		})
	}
}
