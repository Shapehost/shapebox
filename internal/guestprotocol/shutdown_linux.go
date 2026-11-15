//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type shutdownSupport struct {
	boot     string
	sync     func(context.Context) error
	poweroff func(context.Context) error
}

// ServeWithFirecrackerShutdown is opt-in for qualified systemd guest images only.
// The ordinary Serve path and smoke images never advertise this operation.
func ServeWithFirecrackerShutdown(ctx context.Context, listener net.Listener) error {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		listener.Close()
		return errors.New("unsupported Firecracker shutdown architecture")
	}
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(raw))
	if e != nil || !shutdownBoot.MatchString(boot) {
		listener.Close()
		return errors.New("shutdown boot identity unavailable")
	}
	support := &shutdownSupport{boot: boot, sync: syncShutdownFilesystems, poweroff: requestFirecrackerShutdown}
	return serveWithShutdown(ctx, listener, SweepGuestFiles, func(ctx context.Context) (ownedPTY, error) { return NewPTYManager(ctx) }, support)
}
func syncShutdownFilesystems(ctx context.Context) error {
	for _, path := range []string{"/", "/data"} {
		if e := ctx.Err(); e != nil {
			return e
		}
		fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		e = unix.Syncfs(fd)
		unix.Close(fd)
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
	}
	return nil
}

// Firecracker exits on the guest reboot event. Poweroff can merely halt the
// guest while leaving the VMM alive. This uses normal systemd shutdown ordering,
// never --force; the qualified x86 kernel command line includes reboot=k.
func firecrackerShutdownCommand(ctx context.Context) *exec.Cmd {
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", "--no-block", "reboot")
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	command.WaitDelay = time.Second
	return command
}
func requestFirecrackerShutdown(ctx context.Context) error {
	return firecrackerShutdownCommand(ctx).Run()
}

type shutdownCoordinator struct {
	mu              sync.Mutex
	parent, work    context.Context
	cancelWork      context.CancelFunc
	manager         ownedPTY
	support         *shutdownSupport
	active          sync.WaitGroup
	fenced          bool
	request         *ShutdownRequest
	done            chan struct{}
	result          *ShutdownResult
	failed          bool
	poweroffStarted bool
	poweroffDone    chan struct{}
}

func newShutdownCoordinator(parent, work context.Context, cancel context.CancelFunc, manager ownedPTY, support *shutdownSupport) *shutdownCoordinator {
	return &shutdownCoordinator{parent: parent, work: work, cancelWork: cancel, manager: manager, support: support}
}
func (s *shutdownCoordinator) admit(ctx context.Context) (context.Context, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fenced || s.work.Err() != nil {
		return nil, nil, false
	}
	s.active.Add(1)
	child, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.work, cancel)
	return child, func() { stop(); cancel(); s.active.Done() }, true
}
func (s *shutdownCoordinator) handle(ctx context.Context, q Request, next func(context.Context, Request) Response) Response {
	out := Response{Version: Version, ID: q.ID}
	if q.Op == "shutdown" {
		if q.AndroidAction != nil || q.Android != nil || q.NetworkObserve != nil || q.Version != Version || q.Shutdown == nil || !q.Shutdown.Valid() || q.ID != q.Shutdown.StopOperationID || q.Exec != nil || q.Clock != nil || q.File != nil || q.PTY != nil || q.Discover != nil || q.Network != nil {
			out.Error = "invalid_request"
			return out
		}
		if ctx.Err() != nil {
			out.Error = "shutdown_unconfirmed"
			return out
		}
		r := *q.Shutdown
		if r.GuestBootID != s.support.boot || r.AgentEpoch != s.manager.Epoch() {
			out.Error = "stale_incarnation"
			return out
		}
		s.mu.Lock()
		if s.request != nil && *s.request != r {
			s.mu.Unlock()
			out.Error = "shutdown_conflict"
			return out
		}
		if s.request == nil {
			s.request = &r
			s.fenced = true
			s.done = make(chan struct{})
			s.cancelWork()
			go s.prepare(r)
		}
		done := s.done
		s.mu.Unlock()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			out.Error = "shutdown_unconfirmed"
			return out
		case <-timer.C:
			out.Error = "shutdown_unconfirmed"
			return out
		case <-done:
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.failed || s.result == nil {
			out.Error = "shutdown_unconfirmed"
			return out
		}
		copy := *s.result
		out.Shutdown = &copy
		return out
	}
	if q.Shutdown != nil {
		out.Error = "invalid_request"
		return out
	}
	work, done, ok := s.admit(ctx)
	if !ok {
		out.Error = "shutdown_in_progress"
		return out
	}
	defer done()
	out = next(work, q)
	if q.Op == "ready" && out.Error == "" {
		out.Capabilities = append(out.Capabilities, ShutdownCapability)
		out.ShutdownBootID = s.support.boot
	}
	return out
}
func (s *shutdownCoordinator) sweep(ctx context.Context, now time.Time, fn func(context.Context, time.Time) error) error {
	work, done, ok := s.admit(ctx)
	if !ok {
		return nil
	}
	defer done()
	e := fn(work, now)
	if s.work.Err() != nil {
		return nil
	}
	return e
}
func (s *shutdownCoordinator) prepare(q ShutdownRequest) {
	success := false
	defer func() { s.mu.Lock(); s.failed = !success; close(s.done); s.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(s.parent, 9*time.Second)
	defer cancel()
	drained := make(chan struct{})
	go func() { s.active.Wait(); close(drained) }()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		return
	case <-drained:
	}
	if s.manager.Close(ctx) != nil {
		return
	}
	// In-kernel syncfs cannot be forcibly canceled. It remains this one owned
	// worker; callers time out without ACK and server shutdown reports failure
	// if the worker cannot finish. No replacement worker is spawned on retry.
	if s.support.sync(ctx) != nil || ctx.Err() != nil {
		return
	}
	result := &ShutdownResult{Version: 1, RequestSHA256: q.SHA256(), StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Accepted: true, Drained: true, Synced: true}
	s.mu.Lock()
	s.result = result
	s.mu.Unlock()
	success = true
}
func (s *shutdownCoordinator) afterReply(q Request, r Response) {
	if q.Shutdown == nil || r.Shutdown == nil || r.Shutdown.ValidateFor(*q.Shutdown) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poweroffStarted || s.request == nil || *s.request != *q.Shutdown || s.failed {
		return
	}
	s.poweroffStarted = true
	s.poweroffDone = make(chan struct{})
	go func() {
		defer close(s.poweroffDone)
		ctx, cancel := context.WithTimeout(s.parent, 5*time.Second)
		defer cancel()
		_ = s.support.poweroff(ctx)
	}()
}
func (s *shutdownCoordinator) close() error {
	s.cancelWork()
	s.mu.Lock()
	done, poweroff := s.done, s.poweroffDone
	s.mu.Unlock()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for _, pending := range []chan struct{}{done, poweroff} {
		if pending == nil {
			continue
		}
		select {
		case <-pending:
		case <-timer.C:
			return errors.New("guest shutdown worker incomplete")
		}
	}
	return nil
}
