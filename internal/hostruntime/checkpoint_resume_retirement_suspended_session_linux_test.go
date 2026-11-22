//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// M5 W3c F.4 reproduction (REV_S 188b31a0, test only).
//
// The helper that suspended a source keeps the exited source session in memory:
// PersistentManager.Suspend sets active.State "suspended" and leaves m.session
// (persistent_checkpoint_manager.go), and only helper shutdown stops it
// (persistent_checkpoint_shutdown.go). A resume that is claimed and then fails
// at backend_start returns no session, so m.session stays that old source
// session and m.active stays "suspended" (later resumes reach manager_claim).
//
// In that state retirement lookup answers "not found" (HTTP 200), so the node
// obtains CP preparation authority, and preparation then refuses at the
// fleet_activity stage (checkpoint_resume_retirement_linux.go:166, any
// non-nil session), which the helper answers 409 "preparation unavailable"
// and the node reports as "helper probe rejected". The same refusal applies
// to the version 1 and version 2 policies. Without the retained session (a
// helper that did not perform the suspend, as every fixture so far) both pass.
func TestRetirementPrepareRefusesSameProcessSuspendedSourceSession(t *testing.T) {
	for _, policy := range []string{"v1", "v2"} {
		for _, kind := range []string{"no_session", "suspended_session"} {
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
				b := &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
				if kind == "suspended_session" {
					// Exactly what Suspend leaves in the live helper after E.4.
					m.session = b
					m.active = PersistentStatus{OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, State: "suspended", GuestBootID: source.GuestBootID}
				}
				_, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
				if err != nil || found {
					t.Fatalf("lookup: found=%v err=%v (want not found, nil: the node then asks the CP for preparation authority)", found, err)
				}
				p, err := prepare()
				if kind == "no_session" {
					if err != nil || !p.ValidFor(c) {
						t.Fatalf("control preparation: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatal("preparation accepted with the retained suspended source session")
				}
				if !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), "checkpoint retirement preparation fleet_activity") {
					t.Fatalf("refusal: %v (want fleet_activity, recovery required)", err)
				}
				if len(f.resumeRetirementSessions) != 0 || b.stops != 0 || b.calls != 0 {
					t.Fatalf("refusal left a session or touched the retained source session: sessions=%d stops=%d calls=%d", len(f.resumeRetirementSessions), b.stops, b.calls)
				}
				if m.session != b || m.active.State != "suspended" {
					t.Fatal("refusal changed the manager state")
				}
				t.Logf("%s: lookup not found; preparation refused: %v", policy, err)
			})
		}
	}
}
