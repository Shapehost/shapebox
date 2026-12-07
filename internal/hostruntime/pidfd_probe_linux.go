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

// pidfdPoller is unix.Poll. A session carries one only so a test can inject
// a poll result; nil is unix.Poll.
type pidfdPoller func([]unix.PollFd, int) (int, error)

// pidfdExited reports, without blocking, whether the process behind a pidfd
// has exited (LNX-23). This is the only pidfd liveness probe in the package.
//
// A zero-timeout poll still fails with EINTR when a signal is pending on the
// calling thread: Go's async preemption (SIGURG), a GC stop or a profiler.
// EINTR says nothing about the process, so the poll is retried. Reading it as
// "exited" made a live owner look gone: a fail-open answer wherever "gone"
// permits removal (suspend residue disposal). Every other failure, and a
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
	for {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := poll(p, 0)
		if e == unix.EINTR {
			continue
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
