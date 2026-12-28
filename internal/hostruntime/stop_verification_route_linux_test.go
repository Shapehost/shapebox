package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

func TestStopVerificationFleetRoute(t *testing.T) {
	for _, name := range []string{"exact", "checkpoint_before_challenge", "unlock_before_challenge", "closed", "missing_manager", "replaced_manager", "checkpoint", "session", "profile", "network_workspace", "runtime_lock", "identity_lock", "owner_lock", "fleet_lock", "owner_replaced", "fleet_replaced", "route_replaced", "link", "late_retired_alias", "retired_alias", "final_file_sync", "final_directory_sync", "restart", "wrong_command", "restore", "cancel_final_open", "close_final_open", "during_read"} {
		t.Run(name, func(t *testing.T) {
			f := fleetTestFixture(t)
			f.mu.Lock()
			defer f.mu.Unlock()
			check := func(err error) { t.Helper(); ownershipMust(t, err) }
			lock := func(path string) *os.File {
				l, err := persistentLock(path)
				check(err)
				t.Cleanup(func() { l.Close() })
				return l
			}
			f.lock = lock(f.dir)
			f.runtimeLock = lock(f.p.Workspace)
			f.identityLock = lock(t.TempDir())
			m, s, _ := stopVerificationFixture(t)
			m.mu.Lock()
			defer m.mu.Unlock()
			id := s.id
			v := fleetTestRoute(t, f, id, id)
			m.p = f.ownerProfile(v)
			m.active.ProfileSHA256 = profileHash(m.p)
			m.active.CommandSHA256 = v.CommandSHA256
			m.active.Evidence.RuntimeUID = v.RuntimeUID
			m.lock = lock(m.p.Workspace)
			s.p = m.p
			s.ownership.CommandSHA256 = v.CommandSHA256
			f.managers[id] = m
			guest := &authorizedShutdownFake{}
			stop := strings.Repeat("d", 32)
			proof, err := guest.Shutdown(t.Context(), ShutdownEvidence{Version: 1, StartOperationID: id, StartCommandSHA256: v.CommandSHA256, GuestBootID: m.active.GuestBootID, StopOperationID: stop}, func(string, ShutdownEvidence) error { return nil })
			check(err)
			if name == "checkpoint_before_challenge" || name == "unlock_before_challenge" {
				if name == "unlock_before_challenge" {
					check(unix.Flock(int(m.lock.Fd()), unix.LOCK_UN))
				} else {
					f.checkpointActivities = map[string]*fleetCheckpointActivity{id: {}}
				}
				for i := 0; i < 2; i++ {
					request, err := f.challengeStopStorageLocked(m, "node", strings.Repeat("f", 64), stop, proof, ErrPersistentSourceTimeout)
					if err != ErrRecoveryRequired || request != (executiongrant.StopVerificationRequest{}) {
						t.Fatal("returned a challenge despite failed initial route pin", i, err)
					}
					if a := s.verification; a == nil || !a.spent || a.route != nil || guest.calls != 1 || !m.unfinishedShutdown {
						t.Fatal("failed route pin did not retire the attempt")
					}
					if i != 0 {
						continue
					}
					// The route fixture has no disks. Isolate refusal from later storage checks.
					if _, err := f.pinStopRouteLocked(s.verification); err != ErrRecoveryRequired {
						t.Fatal("initial route unexpectedly valid", err)
					}
					if name == "unlock_before_challenge" {
						check(unix.Flock(int(m.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
					}
					delete(f.checkpointActivities, id)
					_, err = f.pinStopRouteLocked(s.verification)
					check(err)
				}
				return
			}
			_, err = s.challengeStopVerificationLocked(m, "node", strings.Repeat("f", 64), stop, proof, ErrPersistentSourceTimeout)
			check(err)
			a := s.verification
			retired := filepath.Join(m.p.Workspace, fleetRetiredRouteFamily)
			if name == "late_retired_alias" {
				check(os.Mkdir(retired, 0700))
			}
			pin, err := f.pinStopRouteLocked(a)
			check(err)
			path := filepath.Join(f.dir, id+".json")
			replace := func() { check(os.Remove(path)); check(writeExclusive(f.dir, id+".json", v)) }
			switch name {
			case "closed":
				f.closed = true
			case "missing_manager":
				delete(f.managers, id)
			case "replaced_manager":
				f.managers[id] = &PersistentManager{}
			case "checkpoint":
				f.checkpointActivities = map[string]*fleetCheckpointActivity{id: {}}
			case "session":
				m.session = nil
			case "profile":
				m.p.UID++
			case "network_workspace":
				s.p.networkWorkspace = ""
			case "runtime_lock":
				f.runtimeLock = lock(t.TempDir())
			case "identity_lock":
				check(f.identityLock.Close())
			case "owner_lock":
				m.lock = lock(t.TempDir())
			case "fleet_lock":
				f.lock = lock(t.TempDir())
			case "owner_replaced":
				check(os.Rename(m.p.Workspace, m.p.Workspace+".old"))
				check(os.Mkdir(m.p.Workspace, 0700))
			case "fleet_replaced":
				check(os.Rename(f.dir, f.dir+".old"))
				check(os.Mkdir(f.dir, 0700))
			case "route_replaced":
				replace()
			case "link":
				check(os.Link(path, filepath.Join(t.TempDir(), "alias")))
			case "retired_alias":
				dir := filepath.Join(m.p.Workspace, fleetRetiredRouteFamily)
				check(os.Mkdir(dir, 0700))
				check(writeExclusive(dir, strings.Repeat("b", 32)+".json", v))
			case "final_file_sync", "final_directory_sync", "late_retired_alias":
				previous := durableHook
				defer func() { durableHook = previous }()
				reads := 0
				exercised := false
				durableHook = func(op durableOp) error {
					if op.Done {
						return nil
					}
					if op.Kind == "fsync" && op.Label == "read:"+id+".json" {
						reads++
					}
					if reads == 2 && name == "late_retired_alias" && op.Kind == "dirfsync" && op.FD == int(f.lock.Fd()) {
						exercised = true
						// Only the pre-existing retired directory changes.
						check(os.WriteFile(filepath.Join(retired, strings.Repeat("b", 32)+".json"), []byte("{}"), 0600))
						return nil
					}
					if reads == 2 && ((name == "final_file_sync" && op.Kind == "fsync") ||
						(name == "final_directory_sync" && op.Kind == "dirfsync" && op.FD == int(f.lock.Fd()))) {
						exercised = true
						return os.ErrPermission
					}
					return nil
				}
				defer func() {
					if !exercised {
						t.Fatal("final route barrier was not exercised")
					}
				}()
			case "restart":
				fleetTestRoute(t, f, id, strings.Repeat("b", 32))
			case "wrong_command":
				v.CommandSHA256 = strings.Repeat("c", 64)
				replace()
			case "restore":
				v.RestoreManifestSHA256 = strings.Repeat("c", 64)
				replace()
			case "cancel_final_open", "close_final_open":
				ctx, cancel := context.WithCancel(f.ctx)
				defer cancel()
				f.ctx = ctx
				old := fleetOpenedHook
				defer func() { fleetOpenedHook = old }()
				opens := 0
				fleetOpenedHook = func(_ *os.File) {
					opens++
					if opens == 3 {
						if name == "cancel_final_open" {
							cancel()
						} else {
							check(f.runtimeLock.Close())
						}
					}
				}
				defer func() {
					if opens != 3 {
						t.Fatalf("expected 3 fleet opens, got %d", opens)
					}
				}()
			case "during_read":
				previous := durableHook
				defer func() { durableHook = previous }()
				changed := false
				durableHook = func(op durableOp) error {
					if !changed && op.Label == "read:"+id+".json" {
						changed = true
						replace()
					}
					return nil
				}
			}
			if (pin.recheckLocked() == nil) != (name == "exact") {
				t.Fatal("unexpected route recheck")
			}
			switch name {
			case "retired_alias", "restart", "wrong_command", "restore", "link", "missing_manager", "checkpoint":
				if _, err := f.pinStopRouteLocked(a); err == nil {
					t.Fatal("accepted inconsistent initial route")
				}
			}
			if a.spent || guest.calls != 1 || !m.unfinishedShutdown {
				t.Fatal("route review changed shutdown state")
			}
		})
	}
}
