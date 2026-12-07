//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// liveChildPidfd starts a sleeping child that outlives any test run (the
// cleanup kills it) and returns its pidfd.
func liveChildPidfd(t *testing.T) (*exec.Cmd, int) {
	t.Helper()
	c := exec.Command("sleep", "3600")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.PidfdOpen(c.Process.Pid, 0)
	if err != nil {
		c.Process.Kill()
		c.Wait()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unix.Close(fd)
		c.Process.Kill()
		c.Wait()
	})
	return c, fd
}

// interruptingPoll is unix.Poll that first fails with EINTR, the way a
// zero-timeout poll does while a signal is pending on the thread.
func interruptingPoll(times int, calls *int) pidfdPoller {
	return func(p []unix.PollFd, timeout int) (int, error) {
		*calls++
		if *calls <= times {
			return 0, unix.EINTR
		}
		return unix.Poll(p, timeout)
	}
}

// LNX-23 (deterministic): EINTR from the probe says nothing about the process.
// A live child stays live and an exited one stays exited however many polls
// are interrupted; any other poll failure, and a pidfd the kernel reports as
// not open, is an error and never an exit.
func TestPidfdExitedRetriesEINTRAndReportsOtherFailures(t *testing.T) {
	c, fd := liveChildPidfd(t)
	for _, times := range []int{0, 1, 7} {
		calls := 0
		exited, err := pidfdExited(fd, interruptingPoll(times, &calls))
		// A real EINTR from the kernel's own poll adds calls.
		if err != nil || exited || calls < times+1 {
			t.Fatalf("live child, %d EINTR: exited=%v err=%v calls=%d", times, exited, err, calls)
		}
	}
	if err := ownershipPIDAlive(fd); err != nil {
		t.Fatal("live child refused", err)
	}
	for name, poll := range map[string]pidfdPoller{
		"ENOMEM": func([]unix.PollFd, int) (int, error) { return 0, unix.ENOMEM },
		"POLLNVAL": func(p []unix.PollFd, _ int) (int, error) {
			p[0].Revents = unix.POLLNVAL
			return 1, nil
		},
	} {
		if exited, err := pidfdExited(fd, poll); !errors.Is(err, errPidfdProbe) || exited {
			t.Fatalf("%s: exited=%v err=%v, want a probe error and no exit", name, exited, err)
		}
	}
	// A thread interrupted on every poll gets an error after a bounded number
	// of retries: never an exit, never an unbounded spin.
	calls := 0
	always := func([]unix.PollFd, int) (int, error) { calls++; return 0, unix.EINTR }
	if exited, err := pidfdExited(fd, always); !errors.Is(err, errPidfdProbe) || exited || calls != pidfdEINTRRetries+1 {
		t.Fatalf("always interrupted: exited=%v err=%v calls=%d", exited, err, calls)
	}
	if exited, err := pidfdExited(-1, nil); !errors.Is(err, errPidfdProbe) || exited {
		t.Fatalf("no pidfd: exited=%v err=%v", exited, err)
	}
	// A failed probe never proves the launched process alive.
	if ownershipPIDAlive(-1) == nil {
		t.Fatal("failed probe reported alive")
	}
	c.Process.Kill()
	c.Wait() // reaped: the pidfd polls POLLIN|POLLHUP
	calls = 0
	if exited, err := pidfdExited(fd, interruptingPoll(3, &calls)); err != nil || !exited {
		t.Fatalf("exited child: exited=%v err=%v", exited, err)
	}
	if ownershipPIDAlive(fd) == nil {
		t.Fatal("exited child reported alive")
	}
}

// childExitedNoReap is the kernel's own answer, independent of poll: waitid
// on the pidfd without reaping. A zeroed siginfo means no state change.
func childExitedNoReap(t *testing.T, fd int) bool {
	t.Helper()
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PIDFD, fd, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			t.Fatal("waitid", err)
		}
		return info.Signo != 0
	}
}

// LNX-23 (real kernel): the flake's mechanism. The polling thread is flooded
// with SIGURG, Go's preemption signal; a zero-timeout poll then fails with
// EINTR on a large share of calls. The probe must still say "live" every time.
// The loop is bounded in wall time so a loaded host cannot stretch it, and the
// child's liveness is confirmed by waitid afterwards.
func TestPidfdExitedLiveChildUnderSignalStorm(t *testing.T) {
	_, fd := liveChildPidfd(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, tid := unix.Getpid(), unix.Gettid()
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			unix.Tgkill(pid, tid, unix.SIGURG)
		}
	}()
	interrupted, failures, probes := 0, 0, 0
	var first error
	deadline := time.Now().Add(5 * time.Second)
	for ; probes < 20000 && time.Now().Before(deadline); probes++ {
		if _, e := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); errors.Is(e, unix.EINTR) {
			interrupted++
		}
		if exited, err := pidfdExited(fd, nil); err != nil || exited {
			failures++
			if first == nil {
				first = errors.Join(err, errors.New("reported exited"))
			}
		}
		if err := ownershipPIDAlive(fd); err != nil {
			failures++
			if first == nil {
				first = err
			}
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("raw zero-timeout polls interrupted by EINTR: %d of %d", interrupted, probes)
	if childExitedNoReap(t, fd) {
		t.Fatal("the child exited during the storm: the run proves nothing")
	}
	if failures != 0 {
		t.Fatalf("live child reported exited or unknown %d times under SIGURG (first: %v)", failures, first)
	}
}

// fakeFirecrackerAPI answers GET / like Firecracker 1.16.0 in state.
func fakeFirecrackerAPI(t *testing.T, state string) *firecracker.Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(firecracker.InstanceInfo{AppName: "Firecracker", ID: "lnx23", State: state, VMMVersion: "1.16.0"})
	})}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	client, err := firecracker.New(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// LNX-23 (real session): the suspend residue owner observation over a real
// owned child. Interrupted polls keep a live, identity-equal owner live; it
// was read as exited (owner_lost), which let a disposal remove the residue of
// a live VMM. A probe that fails is Unknown, and the classification is
// undecided. The identity read and the paused check use the same probe.
func TestPersistentSessionOwnerProbeEINTRIsNotExit(t *testing.T) {
	same := func(v uint64) uint64 { return v }
	t.Run("interrupted_polls_keep_the_owner_live", func(t *testing.T) {
		s, want := checkpointExitSessionFixture(t, same, "")
		s.client = fakeFirecrackerAPI(t, "Paused")
		calls := 0
		s.pidfdPoll = func(p []unix.PollFd, timeout int) (int, error) {
			calls++
			if calls%2 == 1 {
				return 0, unix.EINTR
			}
			return unix.Poll(p, timeout)
		}
		owner, identity, _ := s.observeSuspendResidueOwner(context.Background())
		if owner != (suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}) || identity == nil || *identity != want {
			t.Fatalf("live owner observed as %+v identity %+v (want %+v)", owner, identity, want)
		}
		if calls < 6 {
			t.Fatalf("only %d probe calls: the observation bypassed the session probe", calls)
		}
		if got, err := s.CheckpointRuntimeIdentity(context.Background()); err != nil || got != want {
			t.Fatalf("identity under EINTR %+v %v", got, err)
		}
		f := residueBase()
		f.Owner = owner
		f.Jail = []suspendResidueFile{jailFile("memory", 512<<20), jailFile("state", 14749)}
		if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResiduePausedUnpublished {
			t.Fatalf("live owner classified %q %v", c, err)
		}
	})
	t.Run("failed_probe_is_unknown", func(t *testing.T) {
		s, _ := checkpointExitSessionFixture(t, same, "")
		s.client = fakeFirecrackerAPI(t, "Paused")
		s.pidfdPoll = func([]unix.PollFd, int) (int, error) { return 0, unix.ENOMEM }
		owner, identity, _ := s.observeSuspendResidueOwner(context.Background())
		if owner != (suspendResidueOwner{Session: true, Unknown: true}) || identity != nil {
			t.Fatalf("failed probe observed as %+v identity %+v", owner, identity)
		}
		f := residueBase()
		f.Owner = owner
		if c, _, err := classifySuspendResidue(f); !errors.Is(err, errSuspendResidueUndecided) || c != "" {
			t.Fatalf("unknown owner classified %q %v", c, err)
		}
		if _, err := s.CheckpointRuntimeIdentity(context.Background()); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("identity proved through a failed probe", err)
		}
		if err := ownershipPIDAlive(s.pidfd); err != nil {
			t.Fatal("the owner itself is live", err)
		}
	})
	// One probe fails while every other answers "live" (the child is live;
	// the answers are synthetic so a real EINTR cannot shift which probe
	// fails): probe 2 is inside the identity read, probe 3 is the re-check
	// after Inspect. Either is Unknown, never an exit or a foreign identity.
	for name, failing := range map[string]int{"failed_identity_probe_is_unknown": 2, "failed_recheck_after_inspect_is_unknown": 3} {
		t.Run(name, func(t *testing.T) {
			s, _ := checkpointExitSessionFixture(t, same, "")
			s.client = fakeFirecrackerAPI(t, "Paused")
			calls := 0
			s.pidfdPoll = func([]unix.PollFd, int) (int, error) {
				calls++
				if calls == failing {
					return 0, unix.ENOMEM
				}
				return 0, nil
			}
			owner, identity, _ := s.observeSuspendResidueOwner(context.Background())
			if calls != failing || owner != (suspendResidueOwner{Session: true, Unknown: true}) || identity != nil {
				t.Fatalf("probe %d failing observed as %+v identity %+v after %d probes", failing, owner, identity, calls)
			}
			f := residueBase()
			f.Owner = owner
			if c, _, err := classifySuspendResidue(f); !errors.Is(err, errSuspendResidueUndecided) || c != "" {
				t.Fatalf("classified %q %v", c, err)
			}
		})
	}
}

// LNX-23 (review): Inspect fails closed on a failed probe, but never as a
// VMM exit: a typed exit class would be reported upward (the helper's
// X-Agents-Cloud-VMM-Exit header) for an owner that may be live.
func TestPersistentSessionInspectProbeFailureIsNoExit(t *testing.T) {
	same := func(v uint64) uint64 { return v }
	for name, poll := range map[string]pidfdPoller{
		"ENOMEM":   func([]unix.PollFd, int) (int, error) { return 0, unix.ENOMEM },
		"POLLNVAL": func(p []unix.PollFd, _ int) (int, error) { p[0].Revents = unix.POLLNVAL; return 1, nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := checkpointExitSessionFixture(t, same, "")
			s.client = fakeFirecrackerAPI(t, "Running")
			s.pidfdPoll = poll
			_, err := s.Inspect(context.Background())
			var exit *VMMExitError
			if !errors.Is(err, ErrRecoveryRequired) || errors.As(err, &exit) {
				t.Fatalf("failed probe inspected as %v", err)
			}
			if s.exitClass != "" {
				t.Fatalf("failed probe classified an exit %q", s.exitClass)
			}
		})
	}
}

// LNX-23 (review): with the pidfd live, an identity read that failed proves
// nothing about the owner either. A launched record, process stat or cgroup
// that could not be read, or a cancelled call, is Unknown (undecided); only
// an identity that was read and differs is a foreign one (owner_lost).
func TestPersistentSessionOwnerIdentityUnreadIsUnknown(t *testing.T) {
	same := func(v uint64) uint64 { return v }
	unknown := suspendResidueOwner{Session: true, Unknown: true}
	for name, tc := range map[string]struct {
		ticks   func(uint64) uint64
		prepare func(*testing.T, *persistentSession) context.Context
		want    suspendResidueOwner
	}{
		"launched_record_unreadable": {same, func(t *testing.T, s *persistentSession) context.Context {
			if err := os.Remove(filepath.Join(s.p.Workspace, "persistent-ownership", s.id+".launched.json")); err != nil {
				t.Fatal(err)
			}
			return context.Background()
		}, unknown},
		"cgroup_unreadable": {same, func(t *testing.T, s *persistentSession) context.Context {
			s.cg = filepath.Join(t.TempDir(), "missing")
			return context.Background()
		}, unknown},
		"cancelled": {same, func(t *testing.T, s *persistentSession) context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, unknown},
		// The read succeeded and differs: a foreign identity, as before.
		"identity_differs": {func(v uint64) uint64 { return v + 1 }, func(*testing.T, *persistentSession) context.Context {
			return context.Background()
		}, suspendResidueOwner{Session: true}},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := checkpointExitSessionFixture(t, tc.ticks, "")
			s.client = fakeFirecrackerAPI(t, "Paused")
			ctx := tc.prepare(t, s)
			owner, identity, _ := s.observeSuspendResidueOwner(ctx)
			if owner != tc.want || identity != nil {
				t.Fatalf("observed %+v identity %+v, want %+v", owner, identity, tc.want)
			}
			f := residueBase()
			f.Owner = owner
			c, _, err := classifySuspendResidue(f)
			if tc.want.Unknown && (!errors.Is(err, errSuspendResidueUndecided) || c != "") {
				t.Fatalf("unread identity classified %q %v", c, err)
			}
			if !tc.want.Unknown && (err != nil || c != SuspendResidueOwnerLost) {
				t.Fatalf("foreign identity classified %q %v", c, err)
			}
			if _, err := s.CheckpointRuntimeIdentity(ctx); err == nil {
				t.Fatal("identity proved")
			}
		})
	}
}

// LNX-23 guard: pidfdExited is the package's only pidfd liveness probe. A
// direct unix.Poll elsewhere would bring back the EINTR-as-exit reading.
func TestPidfdLivenessProbeIsTheOnlyPollGuard(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	poll := regexp.MustCompile(`unix\.(Poll|Ppoll)([^A-Za-z0-9_]|$)`)
	// Other ways to ask the kernel "has it exited" without blocking, and an
	// aliased unix or syscall import that would hide a poll from the regexp.
	other := regexp.MustCompile(`(unix|syscall)\.(Select|EpollWait|Waitid|Wait4)([^A-Za-z0-9_]|$)|SYS_(POLL|PPOLL|WAITID|SELECT|PSELECT6|EPOLL_WAIT|EPOLL_PWAIT)`)
	alias := regexp.MustCompile(`^\s*(?:import\s+)?([A-Za-z_][A-Za-z0-9_]*|\.)\s+"(?:golang\.org/x/sys/unix|syscall)"`)
	seen := false
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if m := alias.FindStringSubmatch(line); other.MatchString(line) || (m != nil && m[1] != "import") {
				t.Errorf("%s:%d probes or polls outside pidfdExited (LNX-23): %s", name, i+1, strings.TrimSpace(line))
			}
			if !poll.MatchString(line) {
				continue
			}
			if name != "pidfd_probe_linux.go" {
				t.Errorf("%s:%d polls directly; use pidfdExited (LNX-23): %s", name, i+1, strings.TrimSpace(line))
			}
			seen = true
		}
	}
	if !seen {
		t.Fatal("pidfdExited no longer polls: the guard matches nothing")
	}
}
