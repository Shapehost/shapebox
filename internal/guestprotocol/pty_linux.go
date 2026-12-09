//go:build linux

package guestprotocol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"golang.org/x/sys/unix"
)

const ptyTombstones = 1024

// PTYManager owns processes independently of request/connection lifetimes. Its
// epoch is never persisted; a new agent cannot adopt an old PID or writer lease.
// Guest root is not sandboxed by a PTY. Cleanup kills the original process group,
// hangs up the terminal and kills the session's own systemd scope, which also
// holds descendants that left the group or session (BRW-31, pty_cgroup_linux.go).
// A guest-root process that moves itself to another cgroup is not cleaned.
// Without a scope (no cgroup v2, no systemd-run, or systemd-run failing), open
// fails closed with io_failed.
// There are at most four live sessions and four retained 1MiB output buffers.
// Closed output may be evicted for a new session; readers get an explicit gap.
// Payload-free identity tombstones are bounded and retained for this epoch.
type PTYManager struct {
	mu       sync.Mutex
	epoch    string
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	sessions map[string]*ptySession
	opens    map[string]string
	cgroups  *ptyCgroups
	// uncontained is set only by NewUncontainedPTYManagerForTests.
	uncontained bool
}

type ptySession struct {
	mu                sync.Mutex
	identity          guestpty.Identity
	spec              guestpty.OpenSpec
	openHash          string
	lease             string
	master            *os.File
	masterFD          int
	cmd               *exec.Cmd
	pidfd             int
	cgroups           *ptyCgroups
	uncontained       bool
	scope             *ptyScope
	stop              chan struct{}
	stopOnce          sync.Once
	done              chan struct{}
	pumpDone          chan struct{}
	created, timeUsed time.Time
	buf               []byte
	first, next       uint64
	sequence          uint64
	lastHash          string
	lastResult        guestpty.Result
	rows, cols        int
	finished          bool
	closeRequested    bool
	exitCode          int
	cleanupError      bool
}

func ptyToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func NewPTYManager(parent context.Context) (*PTYManager, error) {
	return newPTYManager(parent, productPTYCgroups)
}

// NewUncontainedPTYManagerForTests is for tests in other packages that need a
// real PTY manager on hosts without systemd. Its sessions get no scope: close
// kills only the original process group (the pre-BRW-31 behaviour). No product
// code may call it (TestUncontainedPTYManagerHasNoProductCaller).
func NewUncontainedPTYManagerForTests(parent context.Context) (*PTYManager, error) {
	return newPTYManager(parent, nil)
}

// newPTYManager with a nil cgroups function makes an uncontained manager.
func newPTYManager(parent context.Context, cgroups func() (*ptyCgroups, error)) (*PTYManager, error) {
	epoch, err := ptyToken()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &PTYManager{epoch: epoch, ctx: ctx, cancel: cancel, done: make(chan struct{}), sessions: map[string]*ptySession{}, opens: map[string]string{}, uncontained: cgroups == nil}
	// A missing scope facility does not stop the agent; each open fails closed.
	if cgroups != nil {
		if c, err := cgroups(); err == nil {
			// Scopes of an earlier agent process are never adopted, only killed.
			_ = c.sweep()
			m.cgroups = c
		}
	}
	go m.maintain()
	return m, nil
}
func (m *PTYManager) Epoch() string { return m.epoch }

// Close cancels sessions and waits at most two seconds. An uninterruptible kernel
// task produces an error, not a false cleanup claim. No PID is signaled after its
// child has been reaped. A caller may subsequently wait again for actual cleanup.
func (m *PTYManager) Close(ctx context.Context) error {
	m.cancel()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("PTY shutdown incomplete")
	case <-m.done:
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		s.mu.Lock()
		bad := s.cleanupError
		s.mu.Unlock()
		if bad {
			return errors.New("PTY cleanup failed")
		}
	}
	return nil
}
func (m *PTYManager) maintain() {
	defer close(m.done)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			m.mu.Lock()
			sessions := make([]*ptySession, 0, len(m.sessions))
			for _, s := range m.sessions {
				sessions = append(sessions, s)
				s.stopSession()
			}
			m.mu.Unlock()
			for _, s := range sessions {
				<-s.done
				s.mu.Lock()
				s.buf = nil
				s.first = s.next
				s.mu.Unlock()
			}
			// open rejects after cancellation, and every monitor has finished.
			if m.cgroups != nil {
				_ = unix.Close(m.cgroups.root)
			}
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for _, s := range m.sessions {
				s.mu.Lock()
				s.expireLocked(now)
				s.mu.Unlock()
			}
			m.mu.Unlock()
		}
	}
}

// Reads count as attachment activity for idle expiry; absolute lifetime never
// extends. Clear bytes synchronously on access, not only on the maintenance tick.
func (s *ptySession) expireLocked(now time.Time) {
	absolute := now.Sub(s.created) >= time.Duration(s.spec.MaxLifetimeMS)*time.Millisecond
	idle := now.Sub(s.timeUsed) >= time.Duration(s.spec.IdleTimeoutMS)*time.Millisecond
	if absolute {
		s.buf = nil
		s.first = s.next
	}
	if !s.finished && (absolute || idle) {
		s.closeRequested = true
		s.stopOnce.Do(func() { close(s.stop) })
	}
}
func (s *ptySession) stopSession() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.finished {
		s.closeRequested = true
		s.stopOnce.Do(func() { close(s.stop) })
	}
}

func ptyRejected(q guestpty.Request, hash, code string) guestpty.Result {
	return guestpty.Result{Version: guestpty.Version, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: hash, Status: "rejected", ErrorCode: code}
}

func (m *PTYManager) Handle(ctx context.Context, q guestpty.Request) guestpty.Result {
	// Detach caller-owned input before validating/hashing the immutable request.
	q.Data = append([]byte(nil), q.Data...)
	if q.Open != nil {
		copy := *q.Open
		q.Open = &copy
	}
	hash, err := q.SHA256()
	if err != nil {
		return ptyRejected(q, "", "invalid_request")
	}
	if q.Identity.AgentEpoch != m.epoch {
		return ptyRejected(q, hash, "stale_epoch")
	}
	if ctx.Err() != nil {
		return ptyRejected(q, hash, "interrupted")
	}
	if m.ctx.Err() != nil {
		return ptyRejected(q, hash, "interrupted")
	}
	if q.Op == "open" {
		return m.open(ctx, q, hash)
	}
	m.mu.Lock()
	s := m.sessions[q.Identity.SessionID]
	m.mu.Unlock()
	if s == nil {
		return ptyRejected(q, hash, "not_found")
	}
	s.mu.Lock()
	if s.identity != q.Identity {
		s.mu.Unlock()
		return ptyRejected(q, hash, "conflict")
	}
	s.expireLocked(time.Now())
	if q.Op == "close" {
		s.mu.Unlock()
		s.stopSession()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-s.done:
		case <-ctx.Done():
			r := ptyRejected(q, hash, "interrupted")
			r.Status = "unknown"
			return r
		case <-timer.C:
			r := ptyRejected(q, hash, "outcome_unknown")
			r.Status = "unknown"
			return r
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.result(q, hash)
	}
	defer s.mu.Unlock()
	now := time.Now()
	s.expireLocked(now)
	switch q.Op {
	case "inspect":
		return s.result(q, hash)
	case "read":
		r := s.result(q, hash)
		if r.Status == "unknown" {
			return r
		}
		if q.Cursor < s.first {
			r.Status = "gap"
			r.ErrorCode = "output_gap"
			r.ExitCode = nil
			r.WriterLease = ""
			r.FirstOffset = s.first
			r.NextOffset = s.first
			return r
		}
		if q.Cursor > s.next {
			return ptyRejected(q, hash, "invalid_request")
		}
		count := s.next - q.Cursor
		if count > uint64(q.MaxBytes) {
			count = uint64(q.MaxBytes)
		}
		r.Data = make([]byte, int(count))
		if count > 0 {
			position := q.Cursor % guestpty.MaxOutputBytes
			n := copy(r.Data, s.buf[position:])
			copy(r.Data[n:], s.buf[:int(count)-n])
		}
		r.NextOffset = q.Cursor + count
		if !s.finished && !s.closeRequested {
			s.timeUsed = now
		}
		return r
	case "input", "resize":
		if q.WriterLease != s.lease {
			return ptyRejected(q, hash, "lease_mismatch")
		}
		if q.Sequence == s.sequence && s.sequence > 0 {
			if hash != s.lastHash {
				return ptyRejected(q, hash, "conflict")
			}
			return s.lastResult
		}
		if q.Sequence < s.sequence {
			return ptyRejected(q, hash, "sequence_too_old")
		}
		if q.Sequence != s.sequence+1 {
			return ptyRejected(q, hash, "sequence_gap")
		}
		if s.finished || s.closeRequested {
			return ptyRejected(q, hash, "expired")
		}
		s.sequence = q.Sequence
		s.lastHash = hash
		// Consume sequence before the syscall: partial/ambiguous input is never sent
		// again by an exact retry, even if the reply or request context disappears.
		if q.Op == "resize" {
			err = unix.IoctlSetWinsize(s.masterFD, unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(q.Rows), Col: uint16(q.Cols)})
			if err == nil {
				s.rows = q.Rows
				s.cols = q.Cols
			}
		} else {
			end := time.Now().Add(time.Second)
			if deadline, ok := ctx.Deadline(); ok && deadline.Before(end) {
				end = deadline
			}
			err = s.master.SetWriteDeadline(end)
			if err == nil {
				fired := make(chan struct{})
				stop := context.AfterFunc(ctx, func() { defer close(fired); _ = s.master.SetWriteDeadline(time.Now()) })
				n, writeErr := s.master.Write(q.Data)
				if !stop() {
					<-fired
				}
				err = writeErr
				if n != len(q.Data) && err == nil {
					err = io.ErrShortWrite
				}
			}
		}
		r := s.result(q, hash)
		if err != nil {
			r = ptyRejected(q, hash, "outcome_unknown")
			r.Status = "unknown"
		} else {
			s.timeUsed = now
		}
		s.lastResult = r
		return r
	default:
		return ptyRejected(q, hash, "invalid_request")
	}
}
func (s *ptySession) result(q guestpty.Request, hash string) guestpty.Result {
	r := guestpty.Result{Version: guestpty.Version, SessionID: s.identity.SessionID, AgentEpoch: s.identity.AgentEpoch, RequestSHA256: hash, Status: "running", NextSequence: s.sequence + 1, FirstOffset: s.first, NextOffset: s.next, Rows: s.rows, Cols: s.cols}
	if s.cleanupError {
		r = ptyRejected(q, hash, "io_failed")
		r.Status = "unknown"
	} else if s.finished {
		r.Closed = true
		if s.closeRequested {
			r.Status = "closed"
		} else {
			r.Status = "exited"
			code := s.exitCode
			r.ExitCode = &code
		}
	} else if s.closeRequested {
		r = ptyRejected(q, hash, "interrupted")
		r.Status = "unknown"
	}
	return r
}
func (m *PTYManager) open(ctx context.Context, q guestpty.Request, hash string) guestpty.Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil || ctx.Err() != nil {
		return ptyRejected(q, hash, "interrupted")
	}
	if s := m.sessions[q.Identity.SessionID]; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.openHash != hash {
			return ptyRejected(q, hash, "conflict")
		}
		s.expireLocked(time.Now())
		r := s.result(q, hash)
		if !s.finished && !s.closeRequested {
			r.WriterLease = s.lease
		}
		return r
	}
	if _, used := m.opens[q.Identity.OpenID]; used {
		return ptyRejected(q, hash, "conflict")
	}
	if len(m.sessions) >= ptyTombstones {
		return ptyRejected(q, hash, "session_limit")
	}
	active, buffers := 0, 0
	var oldest *ptySession
	for _, s := range m.sessions {
		s.mu.Lock()
		if !s.finished {
			active++
		}
		if len(s.buf) > 0 {
			buffers++
			if s.finished && (oldest == nil || s.created.Before(oldest.created)) {
				oldest = s
			}
		}
		s.mu.Unlock()
	}
	if active >= guestpty.MaxSessions {
		return ptyRejected(q, hash, "session_limit")
	}
	if buffers >= guestpty.MaxSessions {
		if oldest == nil {
			return ptyRejected(q, hash, "session_limit")
		}
		oldest.mu.Lock()
		oldest.buf = nil
		oldest.first = oldest.next
		oldest.mu.Unlock()
	}
	lease, err := ptyToken()
	if err != nil {
		return ptyRejected(q, hash, "io_failed")
	}
	s := &ptySession{cgroups: m.cgroups, uncontained: m.uncontained, identity: q.Identity, spec: *q.Open, openHash: hash, lease: lease, created: time.Now(), timeUsed: time.Now(), rows: q.Open.Rows, cols: q.Open.Cols, buf: make([]byte, guestpty.MaxOutputBytes), stop: make(chan struct{}), done: make(chan struct{}), pumpDone: make(chan struct{})}
	// Reserve the immutable IDs even if spawning fails: an ambiguous open cannot
	// silently create a replacement process under the same identity.
	m.sessions[q.Identity.SessionID] = s
	m.opens[q.Identity.OpenID] = q.Identity.SessionID
	if err = s.start(); err != nil {
		s.finished = true
		s.cleanupError = true
		s.buf = nil
		close(s.pumpDone)
		close(s.done)
		return ptyRejected(q, hash, "io_failed")
	}
	r := s.result(q, hash)
	r.WriterLease = s.lease
	go s.pump()
	go s.monitor()
	return r
}

// TIOCSPTLCK unlocks the slave; TIOCGPTPEER opens it without pathname races.
// Setsid+Setctty acquires the controlling terminal in the child, never parent.
// Sources: man7.org/linux/man-pages/man2/TIOCGPTPEER.2const.html and
// man7.org/linux/man-pages/man2/TIOCSCTTY.2const.html.
func (s *ptySession) start() error {
	if s.cgroups == nil && !s.uncontained {
		return errPTYCgroup
	}
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	master := os.NewFile(uintptr(fd), "guest-pty-master")
	fail := func(err error) error { master.Close(); return err }
	if err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail(err)
	}
	slaveValue, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TIOCGPTPEER), uintptr(unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC))
	if errno != 0 {
		return fail(errno)
	}
	slaveFD := int(slaveValue)
	slave := os.NewFile(uintptr(slaveFD), "guest-pty-slave")
	defer slave.Close()
	if err = unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(s.rows), Col: uint16(s.cols)}); err != nil {
		return fail(err)
	}
	shell := []string{"/bin/sh", "-i"}
	var name string
	cgroupFD := -1
	if s.cgroups != nil {
		if name, err = ptyScopeName(); err != nil {
			return fail(err)
		}
		if s.cgroups.place == ptyPlaceClone {
			if cgroupFD, err = s.cgroups.prepareClone(name); err != nil {
				return fail(err)
			}
		} else {
			shell = systemdRunArgs(name, shell...)
		}
	}
	cmd := exec.Command(shell[0], shell[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "TERM=xterm-256color", "ENV=/dev/null", "PS1=$ "}
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if cgroupFD >= 0 {
		// Test placement: the shell never runs outside its cgroup.
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = cgroupFD
	}
	err = cmd.Start()
	if cgroupFD >= 0 {
		unix.Close(cgroupFD)
	}
	if err != nil {
		if cgroupFD >= 0 {
			_ = s.cgroups.removeClone(name)
		}
		return fail(err)
	}
	// Nothing but systemd-run (before its exec) runs until placement is seen; on
	// any failure the process group is killed and, if it exists, the scope too.
	abort := func(scope *ptyScope) {
		_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if scope != nil {
			_ = scope.kill(time.Now().Add(ptyCgroupDrain))
		}
		_ = cmd.Wait()
		if scope != nil {
			_ = scope.drain(time.Now().Add(ptyCgroupDrain))
			_ = scope.release()
		} else if cgroupFD >= 0 {
			_ = s.cgroups.removeClone(name)
		}
	}
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		abort(nil)
		return fail(err)
	}
	if s.cgroups != nil {
		scope, err := s.cgroups.awaitPlacement(name, cmd.Process.Pid, pidfd)
		if err != nil {
			_ = unix.Close(pidfd)
			abort(nil)
			return fail(err)
		}
		s.scope = scope
	}
	s.master = master
	s.masterFD = fd
	s.cmd = cmd
	s.pidfd = pidfd
	return nil
}
func (s *ptySession) pump() {
	defer close(s.pumpDone)
	chunk := make([]byte, 4096)
	for {
		n, err := s.master.Read(chunk)
		if n > 0 {
			s.mu.Lock()
			if len(s.buf) > 0 {
				position := s.next % guestpty.MaxOutputBytes
				first := copy(s.buf[position:], chunk[:n])
				copy(s.buf, chunk[first:n])
				s.next += uint64(n)
				if s.next-s.first > guestpty.MaxOutputBytes {
					s.first = s.next - guestpty.MaxOutputBytes
				}
			} else {
				s.next += uint64(n)
				s.first = s.next
			}
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}
func (s *ptySession) monitor() {
	defer close(s.done)
	natural := false
	for {
		select {
		case <-s.stop:
			goto finish
		default:
		}
		poll := []unix.PollFd{{Fd: int32(s.pidfd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 100)
		if err != nil && !errors.Is(err, unix.EINTR) {
			s.mu.Lock()
			s.cleanupError = true
			s.mu.Unlock()
			break
		}
		if n > 0 {
			natural = true
			break
		}
	}
finish:
	// No goroutine calls Wait before this signal. The unreaped child holds its PID
	// even after exit, preventing reuse of the process-group ID being signaled.
	if err := unix.Kill(-s.cmd.Process.Pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		s.mu.Lock()
		s.cleanupError = true
		s.mu.Unlock()
	}
	// Descendants that left the process group or session are still in the scope.
	if s.scope != nil {
		if err := s.scope.kill(time.Now().Add(ptyCgroupDrain)); err != nil {
			s.mu.Lock()
			s.cleanupError = true
			s.mu.Unlock()
		}
	}
	if natural {
		select {
		case <-s.pumpDone:
		case <-time.After(100 * time.Millisecond):
		}
	}
	// Hangup is kernel-bound to this terminal's foreground group; do not read a
	// numeric foreground PGID and later risk signaling a reused unrelated group.
	s.mu.Lock()
	_ = s.master.Close()
	s.mu.Unlock()
	err := s.cmd.Wait()
	_ = unix.Close(s.pidfd)
	<-s.pumpDone
	// A process blocked in the kernel can delay this; that is a cleanup error,
	// not a false claim that every descendant was reaped.
	var drained error
	if s.scope != nil {
		if drained = s.scope.drain(time.Now().Add(ptyCgroupDrain)); drained == nil {
			drained = s.scope.release()
		} else {
			_ = unix.Close(s.scope.dir)
		}
	}
	s.mu.Lock()
	if drained != nil {
		s.cleanupError = true
	}
	s.finished = true
	if s.cmd.ProcessState == nil {
		s.cleanupError = true
		s.exitCode = -1
	} else {
		s.exitCode = s.cmd.ProcessState.ExitCode()
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.cleanupError = true
	}
	s.mu.Unlock()
}
