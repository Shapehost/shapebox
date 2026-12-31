//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// The first stage packet comes only after the parent has provisioned its
// authenticated child. Publish the exact PID with its pidfd retained through
// Wait. Closing the auxiliary channel does not release the service lease.
type ins01LaunchSession struct {
	phase, replies                    string // written only by serve, read after joining it
	barrier                           *ins01SupervisorBarrier
	timeline                          *ins01LaunchTimeline
	relay                             ins01RelayPin
	issue                             func(context.Context, INS01ChildKeys) (INS01ChildChannels, error)
	first                             chan struct{}
	started, announced, ended, failed atomic.Bool
	holder                            atomic.Pointer[ins01StageHolders]
	process                           *os.File
}

func (s *ins01LaunchSession) fail() error {
	if s != nil {
		s.failed.Store(true)
	}
	return ErrRecoveryRequired
}

func (s *ins01LaunchSession) guard(ctx context.Context, stopped bool) error {
	if s == nil || s.failed.Load() || !s.started.Load() || s.ended.Load() || s.first == nil || ctx == nil || upgradeReviewExpired(ctx) {
		return s.fail()
	}
	h := s.holder.Load()
	if h == nil || h.check(ctx, stopped) != nil || h.stage.Load() == nil || s.ended.Load() || s.failed.Load() {
		return s.fail()
	}
	if s.announced.CompareAndSwap(false, true) {
		if stopped {
			return s.fail()
		}
		close(s.first)
	}
	return nil
}

// The owner does not install a listener until its own request and public
// proposal have been approved independently. Only the exact installer may
// receive the envelope and make subsequent signed witness requests.
func (s *ins01LaunchSession) serve(ctx context.Context, listener *os.File, request ins01LaunchRequest) (err error) {
	if s == nil || !s.started.CompareAndSwap(false, true) || ctx == nil || upgradeReviewExpired(ctx) || s.failed.Load() ||
		listener == nil || s.issue == nil || s.timeline == nil || s.timeline.draft == nil || s.first == nil || s.barrier == nil ||
		!request.authorized() || !s.relay.intact() {
		return s.fail()
	}
	d := s.timeline.draft
	if d.in.protected == nil || d.in.protected(ctx) != nil || !validHash(d.reviewed) {
		return s.fail()
	}
	s.phase = "accept"
	peer, err := s.relay.accept(ctx, listener)
	if err != nil {
		return s.fail()
	}
	defer func() {
		if peer.Close() != nil || s.failed.Load() || upgradeReviewExpired(ctx) {
			err = s.fail()
		}
	}()
	s.phase = "peer"
	child, pid, err := s.relay.authorize(ctx, peer, false)
	if err != nil {
		return s.fail()
	}
	s.phase = "process"
	s.process = pid
	live := func(step context.Context) error {
		if !s.ended.Load() && !s.failed.Load() && child.intact(step) && s.timeline.holds(step) && d.in.protected(step) == nil &&
			s.timeline.holds(step) && child.intact(step) && !s.ended.Load() && !s.failed.Load() {
			return nil
		}
		return s.fail()
	}
	h := &ins01StageHolders{pid: child.pid, state: d.in.state, reviewed: d.reviewed, live: live}
	if live(ctx) != nil || !s.holder.CompareAndSwap(nil, h) {
		return s.fail()
	}
	x := newINS01Exchange(child)
	s.phase = "begin"
	if x.serveStart(ctx, d, request, s.timeline, s.issue, &s.phase) != nil {
		return s.fail()
	}
	s.phase = "requests"
	if x.serveWitnesses(ctx, d.reviewed, s.answer) != nil {
		return s.fail()
	}
	s.phase = "retirement"
	if !s.barrier.used.Load() || !INS01RollbackPair && (s.barrier.qualification == nil || s.barrier.qualification.gate == nil || !s.barrier.qualification.gate.finished.Load()) || !x.closed.Load() || x.lost.Load() || s.failed.Load() ||
		!s.announced.Load() || h.lost.Load() || h.data.Load() == nil || h.agent.Load() == nil ||
		h.stage.Load() == nil || h.stage.Load() != s.timeline.stage.Load() || !s.ended.CompareAndSwap(false, true) {
		return s.fail()
	}
	return nil
}

// closeProcess runs once after both serve and the installer's Wait have returned.
func (s *ins01LaunchSession) closeProcess() error {
	if s == nil || s.process == nil {
		return s.fail()
	}
	pid := s.process
	s.process = nil
	fds := []unix.PollFd{{Fd: int32(pid.Fd()), Events: unix.POLLIN}}
	n, err := supervisorPoll(fds, unix.Poll)
	events := fds[0].Revents
	if pid.Close() != nil || err != nil || n != 1 || events != unix.POLLIN && events != unix.POLLIN|unix.POLLHUP {
		return s.fail()
	}
	return nil
}

// A silent disconnect or an open, still-running pidfd is never a terminal.
func (s *ins01LaunchSession) retire() error {
	if s.closeProcess() != nil || s.failed.Load() || !s.ended.Load() || !s.announced.Load() || !s.started.Load() ||
		s.timeline == nil || s.timeline.failed.Load() || !s.relay.intact() {
		return s.fail()
	}
	return nil
}
