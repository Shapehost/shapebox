//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Deliberately has no Stop method. A held launch can fence only its own
// child and must leave the remaining workspace to recovery.
type damageAttemptTestChild struct {
	done  <-chan struct{}
	calls int
	fail  bool
}

func (c *damageAttemptTestChild) stopOwnedProcess() error {
	c.calls++
	select {
	case <-c.done:
	default:
		return errors.New("fenced child before source activity completed")
	}
	if c.fail {
		return ErrRecoveryRequired
	}
	return nil
}

func TestDamageAttemptOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned workspace")
	}
	for _, kind := range []string{"success", "duplicate", "canceled", "unlocked", "fence_retry", "close_waits"} {
		t.Run(kind, func(t *testing.T) {
			open := func() (*os.File, *os.File) {
				t.Helper()
				root, err := os.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { root.Close() })
				if err := root.Chmod(0700); err != nil {
					t.Fatal(err)
				}
				lock, err := persistentLockAt(root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { lock.Close() })
				return root, lock
			}
			root, lock := open()
			runtimeRoot, runtimeLock := open()
			service, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &PersistentFleet{ctx: service, cancel: cancel, runtimeLock: runtimeLock}
			source, id := strings.Repeat("a", 32), strings.Repeat("b", 32)
			f.mu.Lock()
			call, done, err := f.beginRecoveryObservationLocked(t.Context(), source)
			f.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			finish := func() {
				if done != nil {
					done()
					done = nil
				}
			}
			defer finish()

			// A new open description competes with the transferred lock even
			// in this process. A duplicated descriptor would not test exclusion.
			checkLock := func(dir *os.File, busy bool) {
				t.Helper()
				other, e := persistentLockAt(dir)
				if other != nil {
					other.Close()
				}
				if busy && !errors.Is(e, ErrBusy) || !busy && e != nil {
					t.Fatalf("lock %q busy=%v err=%v", dir.Name(), busy, e)
				}
			}
			if kind == "canceled" || kind == "unlocked" {
				request, offered := call, lock
				if kind == "canceled" {
					expired, stop := context.WithCancel(call)
					stop()
					request = expired
				} else {
					offered, err = os.Open(root.Name())
					if err != nil {
						t.Fatal(err)
					}
					defer offered.Close()
				}
				if a, e := f.holdDamageAttempt(request, source, id, root, offered); a != nil || e == nil {
					t.Fatal("invalid launch acquired a hold", e)
				}
				checkLock(root, true)
				if err := lock.Close(); err != nil {
					t.Fatal(err)
				}
				checkLock(root, false)
				finish()
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				checkLock(runtimeRoot, false)
				return
			}
			attempt, err := f.holdDamageAttempt(call, source, id, root, lock)
			if err != nil || attempt == nil {
				t.Fatal("hold", err)
			}
			child := &damageAttemptTestChild{done: f.checkpointActivities[source].done, fail: kind == "fence_retry"}
			attempt.child = child
			if kind == "duplicate" {
				if a, e := f.holdDamageAttempt(call, source, id, root, lock); a != nil || e == nil {
					t.Fatal("duplicate launch acquired a hold", e)
				}
			}
			if err := lock.Close(); err != nil {
				t.Fatal(err)
			}
			checkLock(root, true)
			checkLock(runtimeRoot, true)
			wantCalls := 1
			if kind == "close_waits" {
				closed := make(chan error, 1)
				go func() { closed <- f.Close() }()
				select {
				case <-call.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("close did not cancel the source activity")
				}
				select {
				case e := <-closed:
					t.Fatal("close returned during source activity", e)
				default:
				}
				checkLock(root, true)
				checkLock(runtimeRoot, true)
				finish()
				select {
				case err = <-closed:
				case <-time.After(5 * time.Second):
					t.Fatal("close did not resume after source activity")
				}
			} else {
				finish()
				if kind == "fence_retry" {
					if e := f.Close(); e == nil || child.calls != 1 {
						t.Fatalf("uncertain fence calls=%d err=%v", child.calls, e)
					}
					checkLock(root, true)
					checkLock(runtimeRoot, true)
					child.fail = false
					wantCalls++
				}
				err = f.Close()
			}
			if err != nil || child.calls != wantCalls {
				t.Fatalf("close calls=%d want=%d err=%v", child.calls, wantCalls, err)
			}
			checkLock(root, false)
			checkLock(runtimeRoot, false)
		})
	}
}
