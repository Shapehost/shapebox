package serviceinstall

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func ownerAttemptFixture(t *testing.T, dir string) *os.File {
	t.Helper()
	journalOK(t, os.Chmod(dir, 0700))
	for _, n := range []string{upgradeOwnerLockName, upgradeOwnerAttemptName} {
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		journalOK(t, err)
		journalOK(t, f.Close())
	}
	root, err := os.Open(dir)
	journalOK(t, err)
	t.Cleanup(func() { root.Close() })
	return root
}

func ownerAttemptLife(t *testing.T, root *os.File, pin upgradeOwnerPin, lost chan struct{}) *installedLifetime {
	t.Helper()
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	scope, err := installedLaunchScope(launchScopeBootFixture(t, true, boot))
	journalOK(t, err)
	owner, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
	t.Cleanup(cancel)
	lease, err := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, func(ctx context.Context) error { return ctx.Err() })
	journalOK(t, err)
	life, err := newInstalledLifetime(owner, scope, lease.grant)
	journalOK(t, err)
	t.Cleanup(func() {
		if lease.held != nil {
			life.Close()
			lease.finishLaunch(false)
		}
	})
	return life
}

// The fresh process has no access to the first supervisor's in-memory
// latch. The original slot must be sufficient to refuse another attempt.
func TestUpgradeOwnerAttempt(t *testing.T) {
	trust := hash([]byte("private fixture trust"))
	if args := flag.Args(); len(args) == 1 && args[0] == "owner-attempt-exit" {
		dir, err := os.Getwd()
		journalOK(t, err)
		if filepath.Dir(dir) != "/root" || !strings.HasPrefix(filepath.Base(dir), "service-install-test-") {
			t.Fatal("invalid fixture directory")
		}
		root, err := os.Open(dir)
		journalOK(t, err)
		defer root.Close()
		pin, err := pinUpgradeOwner(root)
		journalOK(t, err)
		life := ownerAttemptLife(t, root, pin, make(chan struct{}))
		journalOK(t, life.reserveLaunch(trust))
		journalOK(t, unix.Kill(os.Getpid(), unix.SIGKILL))
		t.Fatal("survived abrupt exit")
	}
	for _, name := range []string{
		"retired", "process_exit", "unconfirmed", "missing", "partial", "symlink", "hardlink", "fifo", "mode", "owner", "volatile",
		"other_pin", "other_scope", "invalid_trust", "already_started", "duplicate", "replaced", "changed", "lost", "sync_file", "sync_dir",
	} {
		t.Run(name, func(t *testing.T) {
			dir := rootFixture(t)
			if name == "volatile" {
				dir = t.TempDir()
				var fs unix.Statfs_t
				if unix.Statfs(dir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || rootPath(dir, true) != nil {
					t.Skip("requires private tmpfs")
				}
			}
			root := ownerAttemptFixture(t, dir)
			file := filepath.Join(dir, upgradeOwnerAttemptName)
			switch name {
			case "missing":
				journalOK(t, os.Remove(file))
			case "partial":
				journalOK(t, os.WriteFile(file, []byte("{"), 0600))
			case "symlink":
				journalOK(t, os.Rename(file, file+".other"))
				journalOK(t, os.Symlink(file+".other", file))
			case "hardlink":
				journalOK(t, os.Link(file, file+".other"))
			case "fifo":
				journalOK(t, os.Remove(file))
				journalOK(t, unix.Mkfifo(file, 0600))
			case "mode":
				journalOK(t, os.Chmod(file, 0640))
			case "owner":
				journalOK(t, os.Chown(file, 0, int(GID)))
			}
			pin, err := pinUpgradeOwner(root)
			switch name {
			case "missing", "partial", "symlink", "hardlink", "fifo", "mode", "owner":
				if err != ErrRecoveryRequired || pin.occupied != nil {
					t.Fatal("unsafe or occupied slot accepted")
				}
				if name == "missing" {
					if _, err := os.Lstat(file); !os.IsNotExist(err) {
						t.Fatal("created missing slot")
					}
				}
				return
			}
			journalOK(t, err)
			denyFresh := func() {
				t.Helper()
				if _, err := pinUpgradeOwner(root); err != ErrRecoveryRequired {
					t.Fatal("fresh supervisor adopted an occupied slot")
				}
			}
			if name == "process_exit" {
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestUpgradeOwnerAttempt$", "--", "owner-attempt-exit")
				cmd.Dir = dir
				cmd.Env = []string{"PATH=/usr/bin:/bin"}
				out, err := cmd.CombinedOutput()
				if ctx.Err() != nil || err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("unexpected child exit: %v %s", err, out)
				}
				if leaseBusyAfterWait(t, filepath.Join(dir, upgradeOwnerLockName)) {
					t.Fatal("child still holds lock")
				}
				denyFresh()
			}
			lost := make(chan struct{})
			if name == "other_pin" || name == "process_exit" {
				if name == "other_pin" {
					pin.empty.Ino++
				}
				boot, err := smallText("/proc/sys/kernel/random/boot_id")
				journalOK(t, err)
				scope, err := installedLaunchScope(launchScopeBootFixture(t, false, boot))
				journalOK(t, err)
				owner, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
				defer cancel()
				lease, err := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, func(ctx context.Context) error { return ctx.Err() })
				if err != ErrRecoveryRequired || lease != nil {
					t.Fatal("stale pin admitted another plan")
				}
				return
			}
			life := ownerAttemptLife(t, root, pin, lost)
			p := life.lease
			if name == "sync_file" || name == "sync_dir" {
				var synced []string
				life.mu.Lock()
				p.mu.Lock()
				ok := p.reserveLocked(life, trust, func(f *os.File) error {
					synced = append(synced, f.Name())
					if (name == "sync_file") == (f != root) {
						return unix.EIO
					}
					return f.Sync()
				})
				p.mu.Unlock()
				life.mu.Unlock()
				if ok || len(synced) == 0 || synced[0] != upgradeOwnerAttemptName ||
					(name == "sync_file" && len(synced) != 1) || (name == "sync_dir" && (len(synced) != 2 || synced[1] != root.Name())) || life.intact(life.forward) == nil {
					t.Fatal("failed sync did not prevent launch", synced)
				}
				denyFresh()
				return
			}
			commitment := trust
			switch name {
			case "other_scope":
				life.scope.generation = hash(nil)
			case "invalid_trust":
				commitment = ""
			case "already_started":
				life.started = true
			}
			err = life.reserveLaunch(commitment)
			switch name {
			case "other_scope", "invalid_trust", "already_started", "volatile":
				raw, e := os.ReadFile(file)
				if err != ErrRecoveryRequired || e != nil || len(raw) != 0 || life.live() {
					t.Fatal("invalid reservation admitted", err, e)
				}
				return
			}
			journalOK(t, err)
			s := life.scope
			raw, err := os.ReadFile(file)
			journalOK(t, err)
			var r ownerAttemptRecord
			journalOK(t, json.Unmarshal(raw, &r))
			if r.Version != 1 || r.Admission != hash(s.admissionTicket(trust)) || r.Plan != s.reviewed || r.Observation != s.observation ||
				r.Installation != s.installation || r.Generation != s.generation || r.Node != s.node || r.DataDir != s.dataDir || r.Data != s.data || r.Units != s.units ||
				r.Forward != s.forward || r.Until != s.until || r.Directory != pin.dir || r.Lock != pin.file || r.Slot != pin.empty {
				t.Fatal("attempt does not identify this installation and owner")
			}
			denyFresh()
			switch name {
			case "retired", "unconfirmed":
				journalOK(t, life.intact(life.forward))
				journalOK(t, life.Close())
				confirmed := name == "retired"
				if (p.finishLaunch(confirmed) == nil) != confirmed || !pin.occupied.Load() {
					t.Fatal("incorrect latch after retirement")
				}
				denyFresh()
				after, err := os.ReadFile(file)
				journalOK(t, err)
				if string(after) != string(raw) {
					t.Fatal("altered retained proof")
				}
				return
			case "duplicate":
				if life.reserveLaunch(trust) != ErrRecoveryRequired {
					t.Fatal("admitted duplicate reservation")
				}
				after, err := os.ReadFile(file)
				journalOK(t, err)
				if string(after) != string(raw) {
					t.Fatal("appended duplicate attempt")
				}
			case "replaced":
				journalOK(t, os.Rename(file, file+".prior"))
				journalOK(t, os.WriteFile(file, raw, 0600))
			case "changed":
				raw[len(raw)-1] ^= 1
				journalOK(t, os.WriteFile(file, raw, 0600))
			case "lost":
				close(lost)
			}
			select {
			case <-life.ctx.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("lost reservation did not interrupt the owner")
			}
			if life.intact(life.forward) == nil || life.Close() == nil || p.finishLaunch(false) == nil {
				t.Fatal("accepted uncertain retirement")
			}
			denyFresh()
		})
	}
}

// Use the real private parent and a missing executable. No issuer, service
// callback or child is allowed after either owner refusal.
func testParentReservation(t *testing.T, name, boot string, input installedObservationInput, listener UpgradeListener) {
	t.Helper()
	root := ownerAttemptFixture(t, rootFixture(t))
	pin, err := pinUpgradeOwner(root)
	journalOK(t, err)
	reviewed, plan, observation, forward := launchScopeBootFixture(t, false, boot)
	scope, err := installedLaunchScope(reviewed, plan, observation, forward)
	journalOK(t, err)
	input.ca = []byte(admissionFixtureCA)
	input.catalog.NodeID = scope.node
	owner, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
	defer cancel()
	var checked, claimed bool
	slot := filepath.Join(root.Name(), upgradeOwnerAttemptName)
	check := func(ctx context.Context) error {
		checked = true
		raw, err := os.ReadFile(slot)
		journalOK(t, err)
		if len(raw) > 0 {
			claimed = true
			var record ownerAttemptRecord
			journalOK(t, json.Unmarshal(raw, &record))
			if record.Plan != reviewed || record.Admission != hash(scope.admissionTicket(input.trustDigest(hash(input.ca)))) {
				t.Fatal("supervisor saw another attempt")
			}
		} else if claimed {
			t.Fatal("attempt disappeared before exec")
		}
		if name == "before_reserve" || name == "after_reserve" && claimed {
			return ErrRecoveryRequired
		}
		return ctx.Err()
	}
	refuse := func(context.Context) error { t.Fatal("unexpected service operation"); return ErrRecoveryRequired }
	archive, err := os.Open(rootFixture(t))
	journalOK(t, err)
	defer archive.Close()
	intent := upgradeIntentArchive{dir: archive, pin: OperatorPinClient{Node: scope.node, Plan: reviewed,
		Open: func(context.Context) (*upgradegrant.CustodyStream, error) {
			t.Fatal("unexpected custody operation before exec")
			return nil, ErrRecoveryRequired
		}}}
	alias := intent
	alias.dir = root
	if alias.provisioned(scope, root) || !intent.provisioned(scope, root) {
		t.Fatal("invalid intent archive separation")
	}
	terminal, err := launchInstalledUpgrade(owner, nil, root, pin, make(chan struct{}), check, reviewed, plan, observation, forward, input,
		func(ctx context.Context, _ bool) error { return refuse(ctx) }, listener, refuse, intent)
	want := name != "before_reserve"
	if !checked || claimed != want || err != ErrRecoveryRequired || terminal.Valid() || leaseBusyAfterWait(t, filepath.Join(root.Name(), upgradeOwnerLockName)) {
		t.Fatal("unexpected reservation boundary", checked, claimed, err)
	}
	_, err = pinUpgradeOwner(root)
	if (err == ErrRecoveryRequired) != want {
		t.Fatal("incorrect state for fresh supervisor", err)
	}
}
