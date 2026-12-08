//go:build linux

package hostruntime

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// errPidfdProbe marks every pidfdExited failure, so a caller that gets it
// through another function (CheckpointRuntimeIdentity) can tell "the probe
// failed" from "the identity is not the launched process".
var errPidfdProbe = errors.New("pidfd liveness probe failed")

// errRuntimeIdentityUnread marks a CheckpointRuntimeIdentity failure to read
// the launched record, the process stat or the cgroup object. Like a probe
// failure it proves nothing about the owner: only a record that was read and
// differs is a foreign identity (LNX-23).
var errRuntimeIdentityUnread = errors.New("runtime identity unread")

// pidfdEINTRRetries bounds the EINTR retries. A thread interrupted on every
// poll gets an error (Unknown to the caller), never an unbounded spin. Each
// retry needs a new signal; under a tgkill SIGURG flood about half the polls
// are interrupted, so the bound is not reached by chance.
const pidfdEINTRRetries = 1000

// pidfdPoller is unix.Poll. A session carries one only so a test can inject
// a poll result; nil is unix.Poll.
type pidfdPoller func([]unix.PollFd, int) (int, error)

// pidfdExited reports, without blocking, whether the process behind a pidfd
// has exited (LNX-23). This is the only pidfd liveness probe in the package.
//
// A zero-timeout poll still fails with EINTR when a signal is pending on the
// calling thread: Go's async preemption (SIGURG), a GC stop or a profiler.
// EINTR says nothing about the process, so the poll is retried, at most
// pidfdEINTRRetries times. Reading it as "exited" made a live owner look
// gone: a fail-open answer wherever "gone" permits removal (suspend residue
// disposal). Every other failure, and a
// pidfd the kernel reports as not open (POLLNVAL), is an error: the caller
// must treat it as unknown, never as exited and never as live. POLLHUP comes
// with POLLIN once the process is reaped, so any other readiness is an exit.
func pidfdExited(fd int, poll pidfdPoller) (bool, error) {
	if fd < 0 {
		return false, fmt.Errorf("%w: no pidfd", errPidfdProbe)
	}
	if poll == nil {
		poll = unix.Poll
	}
	for retries := 0; ; retries++ {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := poll(p, 0)
		if e == unix.EINTR {
			if retries < pidfdEINTRRetries {
				continue
			}
			return false, fmt.Errorf("%w: interrupted %d times", errPidfdProbe, retries+1)
		}
		if e != nil {
			return false, fmt.Errorf("%w: %w", errPidfdProbe, e)
		}
		if n != 0 && p[0].Revents&unix.POLLNVAL != 0 {
			return false, fmt.Errorf("%w: pidfd not open", errPidfdProbe)
		}
		return n != 0, nil
	}
}

func (s *persistentSession) pidfdExited() (bool, error) {
	return pidfdExited(s.pidfd, s.pidfdPoll)
}
