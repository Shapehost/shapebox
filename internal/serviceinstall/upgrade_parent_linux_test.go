package serviceinstall

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInstalledParent(t *testing.T) {
	if flag.NArg() == 0 && os.Getenv("SHAPEBOX_TEST_NODE_PROBE") != "1" {
		t.Skip("requires disposable executable fixture")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	reviewed := hash([]byte("parent lifetime"))
	if args := flag.Args(); len(args) == 3 && args[0] == "parent-child" {
		// Exercise the same absolute forward boundary as the private launcher.
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65))
		journalOK(t, err)
		forward, ok := stageInstant(string(raw))
		if !ok || time.Until(forward) > 15*time.Second {
			t.Fatal("invalid forward deadline")
		}
		ctx, cancel := context.WithDeadline(t.Context(), forward)
		defer cancel()
		image, channel, socket := os.NewFile(3, "image"), os.NewFile(4, "control"), os.NewFile(5, "stage")
		if !separateStageFiles(image, channel, socket) {
			t.Fatal("expected separate descriptors")
		}
		// Inspect the executed process before opening a competing descriptor.
		var lock unix.Stat_t
		journalOK(t, unix.Lstat(args[2], &lock))
		entries, err := os.ReadDir("/proc/self/fd")
		journalOK(t, err)
		for _, entry := range entries {
			var st unix.Stat_t
			err := unix.Stat("/proc/self/fd/"+entry.Name(), &st)
			if err == unix.ENOENT {
				continue
			}
			journalOK(t, err)
			if st.Dev == lock.Dev && st.Ino == lock.Ino {
				t.Fatal("child inherited service lease")
			}
		}
		contender, err := os.Open(args[2])
		journalOK(t, err)
		if unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("child could claim service lease")
		}
		journalOK(t, contender.Close())
		journalOK(t, stageSend(ctx, socket, []byte("descriptors")))
		stamp, err := upgradeLauncherStamp(image)
		journalOK(t, err)
		journalOK(t, stageSend(ctx, socket, []byte("image")))
		var parent unix.Stat_t
		journalOK(t, unix.Stat(fmt.Sprintf("/proc/%d/exe", os.Getppid()), &parent))
		if interruptedStamp(parent) != stamp {
			t.Fatal("launcher image differs")
		}
		journalOK(t, stageSend(ctx, socket, []byte("parent")))
		s, err := acceptUpgradeLauncher(ctx, image, channel, reviewed, boot)
		journalOK(t, err)
		journalOK(t, stageSend(ctx, socket, []byte("supervised")))
		client, err := newStageClient(ctx, socket, s, reviewed, boot)
		journalOK(t, err)
		journalOK(t, stageSend(ctx, client.socket, []byte("client")))
		_, err = client.exchange(ctx, "probe", 0)
		journalOK(t, err)
		if args[1] == "blocked" || args[1] == "lease_downgrade" || args[1] == "lease_unlock" {
			journalOK(t, stageSend(ctx, client.socket, []byte("waiting")))
		}
		journalOK(t, client.close())
		if args[1] == "blocked" || args[1] == "lease_downgrade" || args[1] == "lease_unlock" {
			// The parent must reap this process on loss without another packet.
			time.Sleep(time.Minute)
			t.Fatal("blocked child survived loss")
		}
		journalOK(t, s.check(ctx))
		journalOK(t, s.Close())
		fmt.Println("verified")
		return
	}
	for _, name := range []string{"success", "blocked", "after_wait", "wrong_reply", "lease_downgrade", "lease_unlock"} {
		t.Run(name, func(t *testing.T) {
			owner, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			binary, err := os.Open("/proc/self/exe")
			journalOK(t, err)
			defer binary.Close()
			stamp, err := upgradeLauncherStamp(binary)
			journalOK(t, err)
			forward := time.Now().Add(15 * time.Second)
			scope := upgradeLaunchScope{forward: forward, until: forward.Add(upgradeCleanupGrace), reviewed: reviewed, boot: boot}
			lost := make(chan struct{})
			blocked := name == "blocked" || name == "lease_downgrade" || name == "lease_unlock"
			served := false
			checks := 0
			// The isolated launcher has a read-only root filesystem.
			// Use its private tmpfs and enforce the lease directory mode.
			dir := t.TempDir()
			journalOK(t, os.Chmod(dir, 0700))
			lock := dir + "/" + upgradeOwnerLockName
			journalOK(t, os.WriteFile(lock, nil, 0600))
			root, err := os.Open(dir)
			journalOK(t, err)
			defer root.Close()
			journalOK(t, os.WriteFile(root.Name()+"/"+upgradeOwnerAttemptName, nil, 0600))
			pin, err := pinUpgradeOwner(root)
			journalOK(t, err)
			lease, err := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, func(ctx context.Context) error {
				if served {
					checks++
					if name == "after_wait" && checks == 2 {
						return ErrRecoveryRequired
					}
				}
				return ctx.Err()
			})
			journalOK(t, err)
			defer func() {
				if lease.held != nil {
					lease.Close()
				}
			}()
			l, err := newInstalledLifetime(owner, scope, lease.grant)
			journalOK(t, err)
			defer func() {
				if lease.held != nil {
					l.Close()
				}
			}()
			refuseNext := func() {
				t.Helper()
				next, e := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, func(ctx context.Context) error { return ctx.Err() })
				if next != nil || e != ErrRecoveryRequired {
					t.Fatal("unconfirmed launch admitted a competing child")
				}
			}
			var revoked time.Time
			pid := 0
			serve := func(step context.Context, peer installedStagePeer) error {
				defer peer.socket.Close()
				pid = peer.pid
				if l.Close() == nil || lease.Close() == nil {
					t.Fatal("retired with a live child")
				}
				// These fixed test-only markers isolate failures before the first
				// protocol packet without exposing child output or identifiers.
				for _, want := range []string{"descriptors", "image", "parent", "supervised", "client"} {
					got, err := stageReceive(step, peer.socket, pid)
					if err != nil || string(got) != want {
						t.Errorf("child did not reach %s", want)
						return ErrRecoveryRequired
					}
				}
				if err := serveStageProbe(step, peer.socket, pid, stamp, reviewed, boot); err != nil {
					t.Error("child probe failed after stage client admission")
					return err
				}
				served = true
				if blocked {
					ready, readErr := stageReceive(step, peer.socket, pid)
					if readErr != nil || string(ready) != "waiting" {
						t.Fatal("child did not finish its probe", readErr)
					}
					revoked = time.Now()
					if name == "lease_unlock" {
						journalOK(t, unix.Flock(int(lease.held.Fd()), unix.LOCK_UN))
						if leaseBusyAfterWait(t, lock) {
							t.Fatal("test did not release kernel lock")
						}
						refuseNext()
					} else if name == "lease_downgrade" {
						// No owner notification or stage request follows.
						journalOK(t, unix.Flock(int(lease.held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
					} else {
						close(lost)
					}
					select {
					case <-step.Done():
					case <-time.After(3 * time.Second):
						t.Fatal("revocation left stage server blocked")
					}
				}
				return nil
			}
			expected := "verified\nPASS\n"
			if name == "wrong_reply" {
				expected = "wrong"
			}
			clean, err := l.runChild(binary, []string{"-test.run=^TestInstalledParent$", "--", "parent-child", name, lock}, []byte(forward.UTC().Format(time.RFC3339Nano)), serve, expected)
			if !served || pid <= 1 || (err == nil) != (name == "success") || clean != (name == "success" || name == "after_wait") {
				t.Fatal("unexpected child result", served, clean, err)
			}
			if blocked && (revoked.IsZero() || time.Since(revoked) > 5*time.Second) {
				t.Fatal("delayed child reaping after loss")
			}
			var status unix.WaitStatus
			if _, e := unix.Wait4(pid, &status, unix.WNOHANG, nil); e != unix.ECHILD {
				t.Fatal("child was not reaped", e)
			}
			if name == "after_wait" && (checks != 2 || l.ctx.Err() == nil) {
				t.Fatal("missing final ownership check")
			}
			if _, err := l.runChild(binary, []string{"unused"}, nil, serve, expected); err == nil {
				t.Fatal("reused lifetime")
			}
			if leaseBusyAfterWait(t, lock) != (name != "lease_unlock") {
				t.Fatal("lease released before retirement")
			}
			retired := l.Close()
			released := lease.finishLaunch(err == nil && retired == nil)
			if (retired == nil) != (name == "success" || name == "wrong_reply") || (released == nil) != (name == "success") || lease.held != nil || leaseBusyAfterWait(t, lock) {
				t.Fatal("incorrect lease retirement", retired, released)
			}
			if name != "success" {
				refuseNext()
			} else {
				next, e := acquireUpgradeOwnerLease(owner, root, pin, scope, lost, func(ctx context.Context) error { return ctx.Err() })
				journalOK(t, e)
				journalOK(t, next.Close())
				t.Log("confirmed child retirement allowed supervisor reuse")
			}
			if name == "lease_unlock" {
				if checks != 0 || owner.Err() != nil {
					t.Fatal("unexpected external owner activity during unlock")
				}
				t.Log("lost kernel lock blocked supervisor reuse through child reap")
			} else if name == "lease_downgrade" {
				if checks != 0 || owner.Err() != nil {
					t.Fatal("unexpected external owner activity during revocation")
				}
				t.Log("lease downgrade interrupted blocked child before retirement")
			} else {
				t.Log("verified service lease contention across exec and release after reap")
			}
		})
	}
}

func leaseBusyAfterWait(t *testing.T, lock string) bool {
	t.Helper()
	probe, err := os.Open(lock)
	journalOK(t, err)
	defer probe.Close()
	err = unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == unix.EWOULDBLOCK {
		return true
	}
	journalOK(t, err)
	return false
}
