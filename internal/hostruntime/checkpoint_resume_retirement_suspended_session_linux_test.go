//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// M5 W3c F.4 reproduction (PR #544, against REV_S 188b31a0).
//
// The helper that suspended a source keeps the exited source session in memory:
// PersistentManager.Suspend sets active.State "suspended" and leaves m.session
// (persistent_checkpoint_manager.go), and only helper shutdown stops it
// (persistent_checkpoint_shutdown.go). A resume that is claimed and then fails
// at backend_start returns no session, so m.session stays that old source
// session and m.active stays "suspended" (later resumes reach manager_claim).
//
// In that state retirement lookup answers "not found" (HTTP 200), so the node
// obtains CP preparation authority. On REV_S preparation then refused at the
// fleet_activity stage (any non-nil session), which the helper answers 409
// "preparation unavailable" and the node reports as "helper probe rejected".
//
// Preparation now accepts exactly that exit-proven source session of this
// checkpoint (retainedExitedSourceLocked) under both policies, and execution
// drops it as checkpoint cleanup does. A session without an exit proof (the
// fence backend #544 used, which models no CheckpointExit) is still refused.
func TestRetirementPrepareRefusesSameProcessSuspendedSourceSession(t *testing.T) {
	for _, policy := range []string{"v1", "v2"} {
		for _, kind := range []string{"no_session", "suspended_session", "unproven_session"} {
			t.Run(policy+"/"+kind, func(t *testing.T) {
				var f *PersistentFleet
				var c CheckpointResumeRetirementCommand
				var prepare func() (CheckpointResumeRetirementPreparation, error)
				if policy == "v1" {
					f, c = claimedRetirementFleetFixture(t)
					prepare = func() (CheckpointResumeRetirementPreparation, error) {
						now := time.Now().UTC()
						q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
						return f.prepareCheckpointResumeRetirement(context.Background(), q, func(CheckpointResumeRetirementPolicy) bool { return true }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
							return c.Resume.CurrentCompatibility, nil
						})
					}
				} else {
					var a *currentRetirementAuthority
					f, c, a = currentRetirementFixture(t)
					prepare = func() (CheckpointResumeRetirementPreparation, error) {
						e, err := prepareCurrentFixture(t, f, c, a)
						return e.Preparation, err
					}
				}
				source := c.Resume.Manifest.Source
				m := f.managers[source.DiskOwnerOperationID]
				if m == nil {
					t.Fatal("fixture has no cached source manager")
				}
				var exited *exitedSourceBackend
				fence := &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
				switch kind {
				case "suspended_session":
					// Exactly what Suspend leaves in the live helper after E.4.
					exited = retainSuspendedSource(t, m, c.Resume.Manifest)
				case "unproven_session":
					m.session = fence
					m.active = PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}
				}
				_, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
				if err != nil || found {
					t.Fatalf("lookup: found=%v err=%v (want not found, nil: the node then asks the CP for preparation authority)", found, err)
				}
				p, err := prepare()
				if kind != "unproven_session" {
					if err != nil || !p.ValidFor(c) {
						t.Fatalf("%s preparation: %v", kind, err)
					}
					r, err := f.RetireCheckpointResume(context.Background(), CheckpointResumeRetirementExecution{Command: c, Preparation: p})
					if err != nil || !r.ValidFor(c) {
						t.Fatalf("%s retirement: %v", kind, err)
					}
					if m.session != nil || exited != nil && exited.stops != 1 {
						t.Fatal("retirement did not drop the retained source session")
					}
					return
				}
				if err == nil {
					t.Fatal("preparation accepted a session without an exit proof")
				}
				if !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), "checkpoint retirement preparation fleet_activity") {
					t.Fatalf("refusal: %v (want fleet_activity, recovery required)", err)
				}
				if len(f.resumeRetirementSessions) != 0 || fence.stops != 0 || fence.calls != 0 {
					t.Fatalf("refusal left a session or touched the retained source session: sessions=%d stops=%d calls=%d", len(f.resumeRetirementSessions), fence.stops, fence.calls)
				}
				if m.session != fence || m.active.State != "suspended" {
					t.Fatal("refusal changed the manager state")
				}
				t.Logf("%s: lookup not found; preparation refused: %v", policy, err)
			})
		}
	}
}
