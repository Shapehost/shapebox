//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"crypto/rand"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Bind the original watch to the receipt before the claim. An exit never
// authorizes an action. It can corroborate one already approved node stop.
type ins01StopWatchKey struct{}

type ins01StopWatch struct {
	self   *ins01StopWatch
	window context.Context
	lose   context.CancelFunc
	live   runningUpgradeUnits
	agent  string
	parent upgradeJournalStamp
	nonce  [32]byte
	fds    [3]unix.PollFd
	end    chan struct{}
	joined chan struct{}

	// Only the synchronous decision and readback use this field.
	dispatchDigest string

	used, approved, closing atomic.Bool
	mu                      sync.Mutex
	phase                   ins01StopPhase
}

type ins01StopPhase uint8

const (
	ins01StopWatching ins01StopPhase = iota
	ins01StopDispatch
	ins01StopExited
	ins01StopVerified
	ins01StopLost
)

func newINS01StopWatch(window context.Context, agent string, live runningUpgradeUnits) (*ins01StopWatch, error) {
	if window == nil || agent == "" || upgradeReviewExpired(window) || window.Value(ins01StopWatchKey{}) != nil {
		return nil, ErrRecoveryRequired
	}
	until, ok := window.Deadline()
	node, helper := live.node.MainPID, live.helper.MainPID
	if !ok || time.Until(until) > 25*time.Second || node <= 1 || helper <= 1 || node == helper ||
		node != live.nodeProcess.pid || helper != live.process.pid {
		return nil, ErrRecoveryRequired
	}
	var before, after unix.Stat_t
	if unix.Lstat(agent, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, ErrRecoveryRequired
	}
	w := &ins01StopWatch{live: live, agent: agent, parent: interruptedStamp(before), end: make(chan struct{}), joined: make(chan struct{})}
	w.self = w
	w.window, w.lose = context.WithCancel(window)
	w.window = context.WithValue(w.window, ins01StopWatchKey{}, w)
	rand.Read(w.nonce[:])
	n := 0
	started := false
	defer func() {
		if !started {
			w.lose()
			for _, p := range w.fds[:n] {
				unix.Close(int(p.Fd))
			}
		}
	}()
	for i, pid := range []int{node, helper} {
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		w.fds[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
		n++
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	w.fds[2] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	n++
	const events = unix.IN_ATTRIB | unix.IN_CREATE | unix.IN_MODIFY | unix.IN_DELETE | unix.IN_MOVED_FROM | unix.IN_MOVED_TO |
		unix.IN_MOVE_SELF | unix.IN_DELETE_SELF | unix.IN_DONT_FOLLOW | unix.IN_ONLYDIR
	if _, err := unix.InotifyAddWatch(fd, agent, events); err != nil ||
		unix.Lstat(agent, &after) != nil || interruptedStamp(after) != w.parent || !w.check(ins01StopWatching) {
		return nil, ErrRecoveryRequired
	}
	started = true
	go w.monitor()
	return w, nil
}

// Only the monitor waits. Every boundary independently reads the same
// descriptors under the phase lock. Never consume inotify events. A pidfd
// stays readable after exit, including POLLIN|POLLHUP after systemd reaps.
func (w *ins01StopWatch) monitor() {
	defer close(w.joined)
	fds := w.fds
	for {
		select {
		case <-w.end:
			return
		case <-w.window.Done():
			w.fail()
			return
		default:
		}
		n, err := unix.Poll(fds[:], 10)
		if err == unix.EINTR {
			continue
		}
		if err != nil || fds[1].Revents != 0 || fds[2].Revents != 0 {
			w.fail()
			return
		}
		if n != 0 {
			if node := fds[0].Revents; node != unix.POLLIN && node != unix.POLLIN|unix.POLLHUP {
				w.fail()
				return
			}
			if !w.check(ins01StopWatching) {
				return
			}
			// Only the node is allowed to be readable. Do not spin on
			// the dead process or detach the helper and directory.
			fds[0].Fd = -1
		}
	}
}

func (w *ins01StopWatch) fail() {
	w.mu.Lock()
	w.phase = ins01StopLost
	w.mu.Unlock()
	w.lose()
}

// Watching means a read-only check at any phase. Advance only one step
// at a time. A queued exit before dispatch is fatal, as is a successful
// command without readiness on this exact node pidfd.
func (w *ins01StopWatch) check(next ins01StopPhase) bool {
	if w == nil || w.self != w {
		return false
	}
	w.mu.Lock()
	ok := w.phase != ins01StopLost && !upgradeReviewExpired(w.window)
	if ok {
		fds := w.fds
		_, err := unix.Poll(fds[:], 0)
		for err == unix.EINTR && !upgradeReviewExpired(w.window) {
			_, err = unix.Poll(fds[:], 0)
		}
		node := fds[0].Revents
		exited := node == unix.POLLIN || node == unix.POLLIN|unix.POLLHUP
		ok = err == nil && fds[1].Revents == 0 && fds[2].Revents == 0 &&
			(node == 0 || exited && w.phase >= ins01StopDispatch) &&
			(w.phase < ins01StopExited || exited) && !upgradeReviewExpired(w.window)
		if next != ins01StopWatching {
			ok = ok && w.used.Load() && w.approved.Load() && next == w.phase+1 &&
				next <= ins01StopVerified && (next == ins01StopDispatch || exited)
			if ok {
				w.phase = next
			}
		}
	}
	if !ok {
		w.phase = ins01StopLost
	}
	w.mu.Unlock()
	if !ok {
		w.lose()
	}
	return ok
}

// Call once after the final independent stopped observation, including
// on every refusal. The synchronous owner is the only closer.
func (w *ins01StopWatch) close() error {
	if w == nil || w.self != w || !w.closing.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	defer w.lose()
	close(w.end)
	<-w.joined
	ok := w.check(ins01StopWatching)
	w.mu.Lock()
	ok = ok && w.used.Load() && w.phase == ins01StopVerified
	w.phase = ins01StopLost
	for _, p := range w.fds {
		if unix.Close(int(p.Fd)) != nil {
			ok = false
		}
	}
	w.mu.Unlock()
	if !ok || upgradeReviewExpired(w.window) {
		return ErrRecoveryRequired
	}
	return nil
}
