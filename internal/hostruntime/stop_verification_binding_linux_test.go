package hostruntime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Both comparators share one real workspace and the same simulated stop.
func stopBindingFixture(t *testing.T) (*stopVerificationAttempt, *authorizedShutdownFake) {
	t.Helper()
	check := func(err error) { t.Helper(); ownershipMust(t, err) }
	m, s, _ := stopVerificationFixture(t)
	m.mu.Lock()
	t.Cleanup(m.mu.Unlock)
	base, o := ownershipFixture(t)
	ws := filepath.Join(base, "ws")
	s.work = filepath.Join(ws, "persistent-disks", s.id)
	s.jail = filepath.Join(s.work, "jails", "firecracker", s.id, "root")
	check(os.MkdirAll(s.jail, 0700))
	lock, err := persistentLock(ws)
	check(err)
	t.Cleanup(func() { lock.Close() })
	m.lock = lock
	s.p = Profile{Workspace: ws, UID: o.RuntimeUID, GID: o.RuntimeGID}
	m.p = s.p
	o.ProfileSHA256 = profileHash(m.p)
	o.RuntimeProfileSHA256 = m.p.RuntimeShape().SHA256()
	m.active.ProfileSHA256 = o.ProfileSHA256
	o.Work, err = ownershipDirectory(s.work, 0, uint32(os.Getegid()))
	check(err)
	jail, err := os.Open(s.jail)
	check(err)
	t.Cleanup(func() { jail.Close() })
	s.jailfd = int(jail.Fd())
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
	start := filepath.Join(ws, persistentJournalName)
	check(os.Mkdir(start, 0700))
	intent := m.active
	intent.State, intent.GuestBootID, intent.Evidence = "starting", "", Evidence{}
	check(writeExclusive(start, s.id+".intent.json", intent))
	check(writeExclusive(start, s.id+".started.json", m.active))
	stop := strings.Repeat("d", 32)
	e := ShutdownEvidence{Version: 1, StartOperationID: s.id, StartCommandSHA256: m.active.CommandSHA256, GuestBootID: m.active.GuestBootID, StopOperationID: stop}
	check(m.recordShutdown("intent", e))
	guest := &authorizedShutdownFake{}
	proof, err := guest.Shutdown(t.Context(), e, m.recordShutdown)
	check(err)
	_, err = s.challengeStopVerificationLocked(m, "node", strings.Repeat("f", 64), stop, proof, ErrPersistentSourceTimeout)
	check(err)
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
