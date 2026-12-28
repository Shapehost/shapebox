package hostruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// Both comparators share one real workspace and the same simulated stop.
func stopBindingFixture(t *testing.T) (*stopVerificationAttempt, *authorizedShutdownFake) {
	t.Helper()
	return stopBindingForFleet(t, nil, true, nil)
}

func stopFleetBindingFixture(t *testing.T, commandAtChallenge bool) (*PersistentFleet, *stopVerificationAttempt, *authorizedShutdownFake) {
	t.Helper()
	return stopFleetBindingWithIDs(t, commandAtChallenge, nil)
}

type stopBindingIDs struct {
	Node, Generation, Start, Command, Boot string
	admit                                  func(PersistentStatus) string
}

// Hold the fleet lock before the manager lock through the last comparison.
func stopFleetBindingWithIDs(t *testing.T, commandAtChallenge bool, ids *stopBindingIDs) (*PersistentFleet, *stopVerificationAttempt, *authorizedShutdownFake) {
	t.Helper()
	requirePoolTransactionLock(t)
	f := fleetTestFixture(t)
	ownershipMust(t, os.Chmod(f.p.Workspace, 0700))
	f.mu.Lock()
	t.Cleanup(f.mu.Unlock)
	lock := func(path string) *os.File {
		l, err := persistentLock(path)
		ownershipMust(t, err)
		t.Cleanup(func() { l.Close() })
		return l
	}
	f.runtimeLock = lock(f.p.Workspace)
	f.lock = lock(f.dir)
	f.identityLock = lock(t.TempDir())
	a, guest := stopBindingForFleet(t, f, commandAtChallenge, ids)
	return f, a, guest
}

func stopBindingForFleet(t *testing.T, f *PersistentFleet, commandAtChallenge bool, ids *stopBindingIDs) (*stopVerificationAttempt, *authorizedShutdownFake) {
	t.Helper()
	check := func(err error) { t.Helper(); ownershipMust(t, err) }
	m, s, _ := stopVerificationFixture(t)
	m.mu.Lock()
	t.Cleanup(m.mu.Unlock)
	base, o := ownershipFixture(t)
	sources, _ := smokeSourcePair(t)
	node, generation, stop := "node", strings.Repeat("f", 64), strings.Repeat("d", 32)
	commandHash := strings.Repeat("a", 64)
	if ids != nil {
		if f == nil || !operationPattern.MatchString(ids.Start) || ids.admit == nil || !digestPattern.MatchString(ids.Command) || !digestPattern.MatchString(ids.Generation) ||
			!bootIDPattern.MatchString(ids.Boot) {
			t.Fatal("invalid stop fixture binding")
		}
		node, generation, commandHash = ids.Node, ids.Generation, ids.Command
		s.id, m.active.OperationID, o.OperationID = ids.Start, ids.Start, ids.Start
		m.active.GuestBootID, m.active.Evidence.GuestBootID = ids.Boot, ids.Boot
	}
	if f == nil {
		s.p = sources
		s.p.Workspace, s.p.UID, s.p.GID = filepath.Join(base, "ws"), o.RuntimeUID, o.RuntimeGID
	} else {
		f.p.RootFS, f.p.DataDisk = sources.RootFS, sources.DataDisk
		v := fleetTestRouteWithCommand(t, f, s.id, s.id, commandHash)
		f.managers[s.id] = m
		s.p = f.ownerProfile(v)
		o.RuntimeUID, o.RuntimeGID, o.CommandSHA256 = v.RuntimeUID, v.RuntimeGID, v.CommandSHA256
		m.active.CommandSHA256, m.active.Evidence.RuntimeUID = v.CommandSHA256, v.RuntimeUID
		s.evidence = m.active.Evidence
	}
	ws := s.p.Workspace
	s.cg = filepath.Join(persistentCgroup, s.id)
	s.namespace = "ac-persistent-" + s.id
	s.ns = "/run/netns/" + s.namespace
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	check(err)
	o.BootID = strings.TrimSpace(string(boot))
	o.Helper, err = ownershipProcess(os.Getpid())
	check(err)
	s.work = filepath.Join(ws, "persistent-disks", s.id)
	s.jail = filepath.Join(s.work, "jails", "firecracker", s.id, "root")
	check(os.MkdirAll(s.jail, 0700))
	lock, err := persistentLock(ws)
	check(err)
	t.Cleanup(func() { lock.Close() })
	m.lock = lock
	m.p = s.p
	o.ProfileSHA256 = profileHash(m.p)
	o.RuntimeProfileSHA256 = m.p.RuntimeShape().SHA256()
	m.active.ProfileSHA256 = o.ProfileSHA256
	o.Work, err = ownershipDirectory(s.work, 0, uint32(os.Getegid()))
	check(err)
	jail, err := unix.Open(s.jail, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	check(err)
	s.jailfd = jail
	t.Cleanup(func() {
		if s.jailfd == jail {
			unix.Close(jail)
		}
	})
	o.Jail, _, err = ownershipObjectFD(s.jailfd)
	check(err)
	for name, id := range map[string]*ObjectIdentity{"root.ext4": &o.RootDisk, "data.ext4": &o.DataDisk} {
		path := filepath.Join(s.jail, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		check(err)
		check(f.Truncate(1024))
		check(f.Chown(int(o.RuntimeUID), int(o.RuntimeGID)))
		*id, _, err = ownershipObjectFD(int(f.Fd()))
		check(err)
		check(f.Close())
	}
	s.ownership = o
	check(writePersistentPrepared(ws, o))
	hash, err := o.SHA256()
	check(err)
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: s.id,
		Process: ProcessIdentity{2000000125, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: o.PreparedAtUTC.Add(time.Second)}
	check(writePersistentLaunched(ws, o, launch))
	s.launched = launch
	s.command = &exec.Cmd{Process: &os.Process{Pid: launch.Process.PID}}
	s.proc = "/proc/" + strconv.Itoa(launch.Process.PID)
	start := filepath.Join(ws, persistentJournalName)
	check(os.Mkdir(start, 0700))
	intent := m.active
	intent.State, intent.GuestBootID, intent.Evidence = "starting", "", Evidence{}
	check(writeExclusive(start, s.id+".intent.json", intent))
	check(writeExclusive(start, s.id+".started.json", m.active))
	if ids != nil {
		stop = ids.admit(m.active)
		if !operationPattern.MatchString(stop) || stop == s.id {
			t.Fatal("invalid admitted stop")
		}
	}
	e := ShutdownEvidence{Version: 1, StartOperationID: s.id, StartCommandSHA256: m.active.CommandSHA256, GuestBootID: m.active.GuestBootID, StopOperationID: stop}
	check(m.recordShutdown("intent", e))
	backend := &postExitStopBackend{}
	backend.err = ErrPersistentSourceTimeout
	guest := &backend.authorizedShutdownFake
	command := s.command
	if !commandAtChallenge {
		s.command = nil
	}
	var handoff func(shutdownBackend, ShutdownEvidence, error)
	if f != nil {
		handoff = f.stopTimeoutHandoffLocked(t.Context(), m, node, generation, stop)
	}
	proof, failure := m.shutdownOriginalLocked(t.Context(), backend, e, handoff)
	if failure != ErrPersistentSourceTimeout || backend.stops != 1 || guest.calls != 1 {
		t.Fatal("lost original post-exit timeout")
	}
	if handoff != nil {
		// A different backend cannot stand in for the captured Linux session,
		// even if its simulated guest result and timeout are otherwise valid.
		if s.verification != nil {
			t.Fatal("accepted foreign shutdown backend")
		}
		// Model the original session returning these values without a live VM.
		handoff(s, proof, failure)
	}
	var request executiongrant.StopVerificationRequest
	if f == nil {
		request, err = s.challengeStopVerificationLocked(m, node, generation, stop, proof, failure)
	} else if s.verification == nil || s.verification.spent {
		err = ErrRecoveryRequired
	} else {
		request = s.verification.request
		if s.verification.route == nil || s.verification.storage == nil || request.ShutdownRequestSHA256 != proof.RequestSHA256 {
			t.Fatal("missing original shutdown binding")
		}
	}
	if !commandAtChallenge {
		s.command = command
		for i := 0; i < 2; i++ {
			if i > 0 {
				request, err = f.challengeStopStorageLocked(m, node, generation, stop, proof, failure)
			}
			if err != ErrRecoveryRequired || request != (executiongrant.StopVerificationRequest{}) || s.verification == nil || !s.verification.spent || s.verification.storage != nil || guest.calls != 1 || !m.unfinishedShutdown {
				t.Fatal("missing challenge command did not permanently retire slot", i, err)
			}
		}
		return s.verification, guest
	}
	check(err)
	if s.verification == nil || request != s.verification.request {
		t.Fatal("challenge did not match retained request")
	}
	s.command = command
	return s.verification, guest
}

func TestStopVerificationBinding(t *testing.T) {
	requireRoot(t, "joint stop verification ownership and journal comparison")
	for _, name := range []string{"exact", "disk_during_pin", "disk_during_recheck", "challenge_during_pin", "challenge_during_recheck", "session", "attempt", "manager", "generation", "lock", "disk", "journal", "deadline", "prepared", "proof"} {
		t.Run(name, func(t *testing.T) {
			a, guest := stopBindingFixture(t)
			m, s := a.manager, a.session
			check := func(err error) { t.Helper(); ownershipMust(t, err) }
			defer func() {
				if guest.calls != 1 || !m.unfinishedShutdown || m.active.State != "running" || a.spent || s.stopped {
					t.Error("changed stop state")
				}
			}()
			disk := filepath.Join(s.jail, "data.ext4")
			changeDisk := func() { check(os.Chtimes(disk, time.Unix(1, 0), time.Unix(1, 0))) }
			changeChallenge := func() { a.request.Challenge = strings.Repeat("e", 64) }
			during := func() {
				prev := durableHook
				t.Cleanup(func() { durableHook = prev })
				fired := false
				t.Cleanup(func() {
					if !fired {
						t.Error("missing journal barrier")
					}
				})
				durableHook = func(op durableOp) error {
					if !op.Done && op.Kind == "dirfsync" && op.Label == "dir:"+persistentShutdownFamily {
						fired = true
						if strings.HasPrefix(name, "disk") {
							changeDisk()
						} else {
							changeChallenge()
						}
					}
					return nil
				}
			}
			if strings.HasSuffix(name, "_during_pin") {
				during()
				if got, err := a.pinBindingLocked(); got != nil || err != ErrRecoveryRequired {
					t.Fatal("accepted drift during pin", err)
				}
				return
			}
			p, err := a.pinBindingLocked()
			check(err)
			switch name {
			case "exact":
				check(p.recheckLocked())
				check(p.recheckLocked())
				return
			case "disk_during_recheck", "challenge_during_recheck":
				during()
			case "session":
				other := *s
				m.session = &other
			case "attempt":
				other := *a
				s.verification = &other
			case "manager":
				other := &PersistentManager{active: m.active, session: s, ctx: m.ctx, lock: m.lock, unfinishedShutdown: true, p: m.p}
				a.manager = other
			case "generation":
				a.request.NodeGenerationSHA256 = strings.Repeat("1", 64)
			case "lock":
				other, err := os.Open(m.p.Workspace)
				check(err)
				defer other.Close()
				a.lock, m.lock = other, other
			case "disk":
				changeDisk()
			case "journal":
				path := filepath.Join(m.p.Workspace, persistentShutdownFamily, s.id+".request.json")
				raw, err := os.ReadFile(path)
				check(err)
				check(os.Rename(path, path+".old"))
				check(os.WriteFile(path, raw, 0600))
				check(os.Remove(path + ".old"))
			case "deadline":
				a.created = a.created.Add(time.Second)
			case "prepared":
				s.ownership.Helper.StartTicks++
			case "proof":
				a.proof.RequestSHA256 = strings.Repeat("c", 64)
			}
			if err := p.recheckLocked(); err != ErrRecoveryRequired {
				t.Fatal("accepted changed binding", err)
			}
		})
	}
}

func TestStopVerificationLaunch(t *testing.T) {
	requireRoot(t, "durable stop ownership comparison")
	for _, tc := range []string{"missing_prepared", "missing_launch", "different_prepared", "wrong_hash", "missing_retained", "different_ticks", "different_executable", "different_time", "different_pid", "different_proc", "unspawned", "duplicate_field", "replace_launch", "changed_process", "failed_sync"} {
		t.Run(tc, func(t *testing.T) {
			a, guest := stopBindingFixture(t)
			s := a.session
			check := func(err error) { t.Helper(); ownershipMust(t, err) }
			defer func() {
				if guest.calls != 1 || a.spent || !a.manager.unfinishedShutdown || a.manager.active.State != "running" {
					t.Fatal("changed original stop")
				}
			}()
			base := filepath.Join(s.p.Workspace, "persistent-ownership", s.id)
			prepared, launched := base+".prepared.json", base+".launched.json"
			switch tc {
			case "missing_prepared":
				check(os.Remove(prepared))
			case "missing_launch":
				check(os.Remove(launched))
			case "different_prepared":
				other := s.ownership
				other.Helper.StartTicks++
				check(os.Remove(prepared))
				check(writePersistentPrepared(s.p.Workspace, other))
			case "wrong_hash":
				b, err := os.ReadFile(launched)
				check(err)
				hash, err := s.ownership.SHA256()
				check(err)
				check(os.WriteFile(launched, []byte(strings.Replace(string(b), hash, strings.Repeat("a", 64), 1)), 0600))
			case "missing_retained":
				s.launched = LaunchedOwnership{}
			case "different_ticks", "different_executable", "different_time":
				other, err := readPersistentLaunched(s.p.Workspace, s.id)
				check(err)
				switch tc {
				case "different_ticks":
					other.Process.StartTicks++
				case "different_executable":
					other.Executable.Inode++
				case "different_time":
					other.LaunchedAt = other.LaunchedAt.Add(time.Second)
				}
				// A well-formed record still names the same PID and prepared digest.
				check(os.Remove(launched))
				check(writePersistentLaunched(s.p.Workspace, s.ownership, other))
			case "different_pid":
				s.command.Process.Pid++
			case "different_proc":
				s.proc = "/proc/1"
			case "unspawned":
				check(os.WriteFile(base+unspawnedSuffix, nil, 0600))
			case "duplicate_field":
				b, err := os.ReadFile(launched)
				check(err)
				check(os.WriteFile(launched, append([]byte(`{"version":1,`), b[1:]...), 0600))
			case "failed_sync":
				prev := durableHook
				defer func() { durableHook = prev }()
				durableHook = func(op durableOp) error {
					if !op.Done && op.Kind == "dirfsync" && op.Label == "dir:persistent-ownership" {
						return os.ErrPermission
					}
					return nil
				}
			case "replace_launch", "changed_process":
				p, err := a.pinBindingLocked()
				check(err)
				if tc == "replace_launch" {
					b, err := os.ReadFile(launched)
					check(err)
					check(os.Rename(launched, launched+".old"))
					check(os.WriteFile(launched, b, 0600))
					check(os.Remove(launched + ".old"))
				} else {
					s.command.Process = &os.Process{Pid: s.command.Process.Pid}
				}
				if p.recheckLocked() != ErrRecoveryRequired {
					t.Fatal("accepted changed launch")
				}
				return
			}
			if p, err := a.pinBindingLocked(); err != ErrRecoveryRequired || p != nil {
				t.Fatal("accepted inconsistent launch", err)
			}
		})
	}
}
