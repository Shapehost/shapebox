package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUpgradeOwnerLease(t *testing.T) {
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{
		"missing_pin", "wrong_file_pin", "wrong_root_pin", "cross_plan", "early_close", "unused", "missing", "mode", "owner", "nonempty", "symlink", "hardlink", "fifo",
		"directory_mode", "directory_replaced", "file_replaced", "lock_lost", "downgraded", "callback_change",
		"owner_loss", "owner_cancel", "loss_before", "owner_refused", "copy", "inheritance", "monitor_blocked_check",
	} {
		t.Run(name, func(t *testing.T) {
			base := rootFixture(t)
			path := filepath.Join(base, "owner")
			journalOK(t, os.Mkdir(path, 0700))
			root, err := os.Open(path)
			journalOK(t, err)
			defer root.Close()
			lock := filepath.Join(path, upgradeOwnerLockName)
			switch name {
			case "missing":
			case "fifo":
				journalOK(t, unix.Mkfifo(lock, 0600))
			case "symlink":
				journalOK(t, os.WriteFile(lock+".other", nil, 0600))
				journalOK(t, os.Symlink(lock+".other", lock))
			default:
				journalOK(t, os.WriteFile(lock, nil, 0600))
			}
			journalOK(t, os.WriteFile(root.Name()+"/"+upgradeOwnerAttemptName, nil, 0600))
			pin, pinErr := pinUpgradeOwner(root)
			switch name {
			case "missing", "fifo", "symlink":
				if pinErr != ErrRecoveryRequired {
					t.Fatal("pinned unavailable lock")
				}
			default:
				journalOK(t, pinErr)
			}
			switch name {
			case "missing_pin":
				pin = upgradeOwnerPin{}
			case "wrong_file_pin":
				pin.file.Ino++
			case "wrong_root_pin":
				pin.dir.Ino++
			}
			forward := time.Now().Add(20 * time.Second)
			scope := upgradeLaunchScope{forward: forward, until: forward.Add(upgradeCleanupGrace), reviewed: hash(nil), boot: boot}
			owner, cancel := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
			defer cancel()
			lost := make(chan struct{})
			switch name {
			case "mode":
				journalOK(t, os.Chmod(lock, 0640))
			case "owner":
				journalOK(t, os.Chown(lock, int(UID), -1))
			case "nonempty":
				journalOK(t, os.WriteFile(lock, []byte("occupied"), 0600))
			case "hardlink":
				journalOK(t, os.Link(lock, lock+".link"))
			case "directory_mode":
				journalOK(t, os.Chmod(path, 0755))
			case "loss_before":
				close(lost)
			}
			checks := 0
			check := func(ctx context.Context) error {
				checks++
				if name == "monitor_blocked_check" && checks == 2 {
					// The lifetime mutex remains held until this callback
					// returns. Only the monitor can interrupt this wait.
					journalOK(t, os.Rename(lock, lock+".old"))
					journalOK(t, os.WriteFile(lock, nil, 0600))
					select {
					case <-ctx.Done():
					case <-time.After(3 * time.Second):
						t.Fatal("lease replacement did not interrupt blocked owner check")
					}
					return nil
				}
				if name == "callback_change" {
					journalOK(t, os.Chmod(lock, 0640))
				}
				if name == "owner_refused" {
					return ErrRecoveryRequired
				}
				return ctx.Err()
			}
			lease, err := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, check)
			switch name {
			case "missing_pin", "wrong_file_pin", "wrong_root_pin", "missing", "mode", "owner", "nonempty", "symlink", "hardlink", "fifo", "directory_mode", "loss_before":
				if err != ErrRecoveryRequired || lease != nil {
					t.Fatal("accepted unavailable or unsafe lease", err)
				}
				if _, err := os.Lstat(lock); name == "missing" && !os.IsNotExist(err) {
					t.Fatal("created missing lock")
				}
				return
			}
			journalOK(t, err)
			t.Cleanup(func() {
				if lease.held != nil {
					lease.held.Close()
				}
			})
			if name == "unused" {
				journalOK(t, lease.Close())
				if l, err := newInstalledLifetime(owner, scope, lease.grant); err == nil || l != nil {
					t.Fatal("admitted a closed lease")
				}
				return
			}
			lifetimeOwner, stopLifetime := context.WithDeadline(t.Context(), scope.until.Add(time.Minute))
			defer stopLifetime()
			l, err := newInstalledLifetime(lifetimeOwner, scope, lease.grant)
			if name == "owner_refused" || name == "callback_change" {
				if err != ErrRecoveryRequired || l != nil || lease.Close() != ErrRecoveryRequired || lease.held != nil {
					t.Fatal("uncertain check admitted or leaked a lease")
				}
				return
			}
			journalOK(t, err)
			other := scope
			other.reviewed = hash([]byte("other plan"))
			competitor := func() (*upgradeOwnerLease, error) {
				return acquireUpgradeOwnerLease(owner, root, pin, other, lost, check)
			}
			busy := func() {
				t.Helper()
				if alternative, err := competitor(); err != ErrRecoveryRequired || alternative != nil {
					t.Fatal("competing plan obtained a lease")
				}
			}
			busy()
			fd := int(lease.held.Fd())
			switch name {
			case "cross_plan", "early_close", "copy":
				if name == "early_close" && lease.Close() != ErrRecoveryRequired {
					t.Fatal("retired a live lifetime")
				}
				if name == "copy" {
					alias := &upgradeOwnerLease{self: lease, held: lease.held}
					if alias.Close() != ErrRecoveryRequired {
						t.Fatal("detached handle released the lock")
					}
				}
				busy()
				independent, err := pinUpgradeOwner(root)
				journalOK(t, err)
				if alt, err := acquireUpgradeOwnerLease(owner, root, independent, other, lost, check); err != ErrRecoveryRequired || alt != nil {
					t.Fatal("kernel lock admitted a second supervisor")
				}
				journalOK(t, l.intact(l.forward))
				journalOK(t, l.Close())
				select {
				case <-l.monitorDone:
				default:
					t.Fatal("lease monitor outlived retirement")
				}
				busy()
				journalOK(t, lease.Close())
				next, err := competitor()
				journalOK(t, err)
				journalOK(t, next.Close())
				return
			case "monitor_blocked_check":
				if l.intact(l.forward) != ErrRecoveryRequired || checks != 2 || owner.Err() != nil ||
					lease.Close() != ErrRecoveryRequired || !leaseBusyAfterWait(t, lock+".old") {
					t.Fatal("blocked check lost the original descriptor or retried the owner")
				}
			case "file_replaced":
				journalOK(t, os.Rename(lock, lock+".old"))
				journalOK(t, os.WriteFile(lock, nil, 0600))
				// Simulate an independent holder of the original stamps.
				// The unlocked replacement must fail even with a fresh latch.
				stale := pin
				stale.occupied = new(atomic.Bool)
				if alternate, err := acquireUpgradeOwnerLease(owner, root, stale, other, lost, check); err != ErrRecoveryRequired || alternate != nil {
					t.Fatal("replacement file accepted")
				}
			case "directory_replaced":
				journalOK(t, os.Rename(path, path+".old"))
				journalOK(t, os.Mkdir(path, 0700))
				journalOK(t, os.WriteFile(lock, nil, 0600))
				fresh, err := os.Open(path)
				journalOK(t, err)
				defer fresh.Close()
				stale := pin
				stale.occupied = new(atomic.Bool)
				if alternate, err := acquireUpgradeOwnerLease(owner, fresh, stale, other, lost, check); err != ErrRecoveryRequired || alternate != nil {
					t.Fatal("replacement directory accepted")
				}
			case "lock_lost":
				journalOK(t, unix.Flock(fd, unix.LOCK_UN))
				busy()
			case "downgraded":
				journalOK(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
			case "inheritance":
				flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
				journalOK(t, err)
				if flags&unix.FD_CLOEXEC == 0 {
					t.Fatal("lease can survive exec")
				}
				journalOK(t, l.Close())
				journalOK(t, lease.Close())
				return
			case "owner_loss", "owner_cancel":
				if name == "owner_loss" {
					close(lost)
				} else {
					cancel()
				}
				select {
				case <-l.ctx.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("loss did not interrupt the lifetime")
				}
				if lease.Close() != ErrRecoveryRequired || lease.held == nil {
					t.Fatal("released lock before retirement")
				}
			}
			if l.intact(l.ctx) != ErrRecoveryRequired || l.ctx.Err() == nil {
				t.Fatal("lost authority survived")
			}
			if name == "lock_lost" {
				journalOK(t, unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
			}
			if l.Close() != ErrRecoveryRequired || lease.Close() != ErrRecoveryRequired || lease.held != nil {
				t.Fatal("revived or leaked a revoked lease")
			}
			if name == "lock_lost" {
				busy()
			}
		})
	}
}
