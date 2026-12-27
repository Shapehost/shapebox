package hostruntime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

func TestStopVerificationDiskSync(t *testing.T) {
	requireRoot(t, "retained disk ownership and stop journal fixtures")
	for _, tc := range []struct {
		name  string
		syncs int
		spent bool
	}{
		{"exact", 2, true},
		{"queued_command", 0, true},
		{"queued_process", 0, true},
		{"queued_late_command", 0, true},
		{"queued_jail", 0, true},
		{"queued_launch", 0, true},
		{"queued_prepared", 0, true},
		{"queued_network", 0, true},
		{"queued_owner_unlock", 0, true},
		{"queued_runtime_downgrade", 0, true},
		{"queued_fleet_unlock", 0, true},
		{"queued_identity_downgrade", 0, true},
		{"owner_downgrade_after_root", 1, true},
		{"runtime_unlock_after_root", 1, true},
		{"fleet_downgrade_after_root", 1, true},
		{"identity_unlock_after_root", 1, true},
		{"pending_data_write", 0, true},
		{"pending_request_replaced", 0, true},
		{"pending_started_replaced", 0, true},
		{"pending_launch_replaced", 0, true},
		{"pending_route", 0, true},
		{"pending_identity_lock", 0, true},
		{"checkpoint", 0, true},
		{"successor", 0, true},
		{"replace_route_after_root", 1, true},
		{"replace_route_after_workspace", 2, true},
		{"change_disk_final_scan_after_workspace", 2, true},
		{"change_cgroup_final_scan_after_workspace", 2, true},
		{"cancel_route_after_workspace", 2, true},
		{"expire_route_after_workspace", 2, true},
		{"wrong_challenge", 0, false},
		{"issued_before_challenge", 0, false},
		{"expired", 0, false},
		{"retired", 0, true},
		{"canceled_before", 0, false},
		{"missing_data", 0, true},
		{"root_error", 1, true},
		{"data_error", 2, true},
		{"cancel_after_root", 1, true},
		{"expire_after_root", 1, true},
		{"replace_data", 1, true},
		{"change_launch", 1, true},
		{"change_root_after_data", 2, true},
		{"cancel_after_data", 2, true},
		{"root_digest", 2, true},
		{"data_digest", 2, true},
		{"work_error", 2, true},
		{"workspace_error", 2, true},
		{"expire_after_workspace", 2, true},
		{"cancel_after_work", 2, true},
		{"expire_after_work", 2, true},
		{"change_data_after_work", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, a, guest := stopFleetBindingFixture(t, tc.name != "queued_late_command")
				if tc.name == "queued_late_command" {
					// The fixture checks refusal before and after restoring the command.
					return
				}
				m, s := a.manager, a.session
				check := func(err error) { t.Helper(); ownershipMust(t, err) }
				raw, err := executiongrant.GenerateKey()
				check(err)
				signer, err := executiongrant.NewSigner(raw)
				check(err)
				request := a.request
				if tc.name == "wrong_challenge" {
					request.Challenge = strings.Repeat("e", 64)
				}
				issued := time.Now()
				if tc.name == "issued_before_challenge" {
					issued = a.created.Add(-time.Millisecond)
				}
				approval, err := signer.SignStopVerification(request, issued)
				check(err)
				if tc.name == "issued_before_challenge" {
					// The signature and its wall-clock window are valid. Only
					// the helper knows when this exact challenge was created.
					check(executiongrant.VerifyStopVerification(signer.PublicKey(), approval, a.request, time.Now()))
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				data := filepath.Join(s.jail, "data.ext4")
				switch tc.name {
				case "queued_owner_unlock":
					check(unix.Flock(int(m.lock.Fd()), unix.LOCK_UN))
				case "queued_runtime_downgrade":
					check(unix.Flock(int(f.runtimeLock.Fd()), unix.LOCK_SH|unix.LOCK_NB))
				case "queued_fleet_unlock":
					check(unix.Flock(int(f.lock.Fd()), unix.LOCK_UN))
				case "queued_identity_downgrade":
					check(unix.Flock(int(f.identityLock.Fd()), unix.LOCK_SH|unix.LOCK_NB))
				case "pending_data_write":
					disk, err := os.OpenFile(data, os.O_WRONLY, 0)
					check(err)
					_, err = disk.WriteAt([]byte{1}, 0)
					check(err)
					check(disk.Close())
					check(os.Chtimes(data, time.Unix(1, 0), time.Unix(1, 0)))
				case "pending_request_replaced", "pending_started_replaced", "pending_launch_replaced":
					family, suffix := persistentShutdownFamily, ".request.json"
					if tc.name == "pending_started_replaced" {
						family, suffix = persistentJournalName, ".started.json"
					} else if tc.name == "pending_launch_replaced" {
						family, suffix = "persistent-ownership", ".launched.json"
					}
					record := filepath.Join(s.p.Workspace, family, s.id+suffix)
					contents, err := os.ReadFile(record)
					check(err)
					check(os.WriteFile(record+".tmp", contents, 0600))
					check(os.Rename(record+".tmp", record))
				case "queued_command":
					s.command = &exec.Cmd{Process: s.command.Process}
				case "queued_process":
					s.command.Process = &os.Process{Pid: s.command.Process.Pid}
				case "queued_jail":
					duplicate, err := unix.Dup(s.jailfd)
					check(err)
					defer unix.Close(duplicate)
					defer func(original int) { s.jailfd = original }(s.jailfd)
					s.jailfd = duplicate
				case "queued_launch":
					// The journal and session agree on the same PID and a
					// different launch, but the original challenge does not.
					s.launched.Process.StartTicks++
					check(os.Remove(filepath.Join(s.p.Workspace, "persistent-ownership", s.id+".launched.json")))
					check(writePersistentLaunched(s.p.Workspace, s.ownership, s.launched))
				case "queued_prepared":
					s.ownership.Helper.StartTicks++
				case "queued_network":
					s.network = &PersistentNetwork{}
				case "checkpoint":
					f.checkpointActivities = map[string]*fleetCheckpointActivity{s.id: {}}
				case "successor":
					fleetTestRoute(t, f, s.id, strings.Repeat("c", 32))
				case "expired":
					time.Sleep(executiongrant.MaxLifetime)
				case "retired":
					a.spent = true
				case "canceled_before":
					cancel()
				case "missing_data":
					check(os.Remove(data))
				}

				path := filepath.Join(f.dir, s.id+".json")
				replaceRoute := func() {
					raw, err := os.ReadFile(path)
					check(err)
					check(os.WriteFile(path+".tmp", raw, 0600))
					check(os.Rename(path+".tmp", path))
				}
				switch tc.name {
				case "pending_route":
					replaceRoute()
				case "pending_identity_lock":
					replacement, err := persistentLock(t.TempDir())
					check(err)
					defer replacement.Close()
					f.identityLock = replacement
				}
				oldOpen := fleetOpenedHook
				defer func() { fleetOpenedHook = oldOpen }()
				afterWorkspace, finalScan := false, false
				fleetOpenedHook = func(_ *os.File) {
					if strings.HasPrefix(tc.name, "queued_") {
						t.Fatal("read fleet after queued owner substitution")
					}
					if !a.spent {
						t.Fatal("route read before spend")
					}
					if finalScan {
						switch tc.name {
						case "cancel_route_after_workspace":
							cancel()
						case "expire_route_after_workspace":
							time.Sleep(executiongrant.MaxLifetime)
						}
					}
				}
				prev := durableHook
				defer func() { durableHook = prev }()
				syncs, workSyncs, workspaceSyncs := 0, 0, 0
				durableHook = func(op durableOp) error {
					if tc.name == "issued_before_challenge" {
						t.Fatal("verification I/O with preissued approval", op)
					}
					if strings.HasPrefix(tc.name, "queued_") {
						t.Fatal("verification I/O after queued owner substitution", op)
					}
					if !a.spent {
						t.Fatal("verification I/O before approval spend")
					}
					if afterWorkspace && op.Done && op.Label == "read:"+s.id+".json" {
						finalScan = true
						if tc.name == "change_cgroup_final_scan_after_workspace" {
							s.cg = ""
						}
						if tc.name == "change_disk_final_scan_after_workspace" {
							check(os.Chtimes(data, time.Unix(1, 0), time.Unix(1, 0)))
						}
					}
					if op.Kind != "fsync" && op.Kind != "dirfsync" {
						t.Fatal("unexpected journal mutation", op)
					}
					if op.Label == "stop-verification-workspace" {
						if !op.Done {
							workspaceSyncs++
							if workSyncs != 1 || op.Kind != "dirfsync" || op.FD != int(a.lock.Fd()) {
								t.Fatal("wrong workspace sync")
							}
							if tc.name == "workspace_error" {
								return unix.EIO
							}
						} else {
							afterWorkspace = true
							switch tc.name {
							case "expire_after_workspace":
								time.Sleep(executiongrant.MaxLifetime)
							case "replace_route_after_workspace":
								replaceRoute()
							}
						}
						return nil
					}
					if op.Label == "stop-verification-work" {
						if !op.Done {
							workSyncs++
							id, _, err := ownershipObjectFD(op.FD)
							check(err)
							if op.Kind != "dirfsync" || syncs != 2 || id != s.ownership.Work {
								t.Fatal("wrong work directory or sync order")
							}
							if tc.name == "work_error" {
								return unix.EIO
							}
						} else {
							switch tc.name {
							case "cancel_after_work":
								cancel()
							case "expire_after_work":
								time.Sleep(executiongrant.MaxLifetime)
							case "change_data_after_work":
								check(os.Chtimes(data, time.Unix(1, 0), time.Unix(1, 0)))
							}
						}
						return nil
					}
					if !strings.HasPrefix(op.Label, "stop-verification:") {
						return nil
					}
					if !op.Done {
						if syncs >= 2 || op.Kind != "fsync" {
							t.Fatal("unexpected sync", op)
						}
						want := [2]ObjectIdentity{s.ownership.RootDisk, s.ownership.DataDisk}
						id, _, err := ownershipObjectFD(op.FD)
						check(err)
						if id != want[syncs] {
							t.Fatal("wrong sync target", id)
						}
						syncs++
						if tc.name == "root_error" && syncs == 1 || tc.name == "data_error" && syncs == 2 {
							return unix.EIO
						}
						return nil
					}
					check(op.Err)
					if syncs == 1 {
						switch tc.name {
						case "owner_downgrade_after_root":
							check(unix.Flock(int(m.lock.Fd()), unix.LOCK_SH|unix.LOCK_NB))
						case "runtime_unlock_after_root":
							check(unix.Flock(int(f.runtimeLock.Fd()), unix.LOCK_UN))
						case "fleet_downgrade_after_root":
							check(unix.Flock(int(f.lock.Fd()), unix.LOCK_SH|unix.LOCK_NB))
						case "identity_unlock_after_root":
							check(unix.Flock(int(f.identityLock.Fd()), unix.LOCK_UN))
						case "replace_route_after_root":
							replaceRoute()
						case "cancel_after_root":
							cancel()
						case "expire_after_root":
							time.Sleep(executiongrant.MaxLifetime)
						case "replace_data":
							check(os.Rename(data, data+".old"))
							check(os.WriteFile(data, make([]byte, 1024), 0600))
							check(os.Chown(data, int(s.ownership.RuntimeUID), int(s.ownership.RuntimeGID)))
						case "change_launch":
							s.launched.Process.StartTicks++
						}
					} else if tc.name == "change_root_after_data" {
						check(os.Chtimes(filepath.Join(s.jail, "root.ext4"), time.Unix(1, 0), time.Unix(1, 0)))
					} else if tc.name == "root_digest" {
						check(os.WriteFile(s.p.RootFS.Path, []byte("ROOT"), 0600))
					} else if tc.name == "data_digest" {
						check(os.WriteFile(s.p.DataDisk.Path, []byte("DATA"), 0600))
					} else if tc.name == "cancel_after_data" {
						cancel()
					}
					return nil
				}
				metrics := new(GenerationMetrics)
				_, err = metrics.Measure(ctx, "stop", func(run context.Context) (GenerationObservation, error) {
					return GenerationObservation{}, f.verifyStopStorageLocked(run, m, signer.PublicKey(), approval)
				})
				if tc.name == "issued_before_challenge" {
					checks := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
					if checks[rootDiskRole].Count != 0 || checks[dataDiskRole].Count != 0 {
						t.Fatal("source check with preissued approval")
					}
				}
				if (tc.name == "exact" || tc.name == "cancel_route_after_workspace" || tc.name == "expire_route_after_workspace" || strings.HasSuffix(tc.name, "_final_scan_after_workspace")) && !finalScan {
					t.Fatal("missing final fleet scan")
				}
				expectedWork := 0
				expectedWorkspace := 0
				if tc.name == "exact" || tc.name == "workspace_error" || strings.HasSuffix(tc.name, "_after_workspace") {
					expectedWorkspace = 1
				}
				if workspaceSyncs != expectedWorkspace {
					t.Fatalf("workspace sync count %d want %d", workspaceSyncs, expectedWorkspace)
				}
				if expectedWorkspace == 1 || strings.HasSuffix(tc.name, "_after_work") || tc.name == "work_error" {
					expectedWork = 1
					checks := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
					for _, role := range []int{rootDiskRole, dataDiskRole} {
						if c := checks[role]; c.Count != 1 || c.Outcomes[0] != 1 || c.Bytes != 4 {
							t.Fatalf("incomplete source check %d: %+v", role, c)
						}
					}
				}
				if workSyncs != expectedWork {
					t.Fatalf("work sync count %d want %d", workSyncs, expectedWork)
				}
				if tc.name == "exact" {
					check(err)
				} else if err != ErrRecoveryRequired {
					t.Fatal("expected recovery fence", err)
				}
				if a.spent != tc.spent {
					t.Fatal("wrong spending state", a.spent)
				}
				if tc.spent {
					fresh, err := signer.SignStopVerification(a.request, time.Now())
					check(err)
					if err := f.verifyStopStorageLocked(t.Context(), m, signer.PublicKey(), fresh); err != ErrRecoveryRequired {
						t.Fatal("replayed challenge", err)
					}
				}
				if syncs != tc.syncs || guest.calls != 1 || !m.unfinishedShutdown || m.active.State != "running" ||
					m.active.Shutdown != nil || s.stopped || s.verification != a {
					t.Fatalf("unexpected stop state after %d syncs, want %d", syncs, tc.syncs)
				}
			})
		})
	}
}

func TestStopVerificationLiveClocks(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Second), now.Add(time.Second)
	for _, tc := range []struct {
		name                               string
		created, deadline, issued, expires time.Time
		live                               bool
	}{
		{"valid", past, future, past, future, true},
		{"issued_now", past, future, now, future, true},
		{"signed_expiry", past, future, past, now, false},
		{"before_issue", past, future, future, future.Add(time.Second), false},
		{"challenge_expiry", now.Add(-executiongrant.MaxLifetime), future, past, future, false},
		{"caller_expiry", past, now, past, future, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			approval := executiongrant.StopVerificationApproval{IssuedAt: tc.issued.UTC(), ExpiresAt: tc.expires.UTC()}
			if got := stopVerificationLive(now, tc.created, tc.deadline, approval); got != tc.live {
				t.Fatalf("validity = %v, want %v", got, tc.live)
			}
		})
	}
}
