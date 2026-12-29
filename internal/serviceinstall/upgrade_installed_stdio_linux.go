package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type installedChildPipes struct {
	input, output *os.File
}

// Like run, consume all inherited descriptors even on refusal. The caller
// must give us exclusive use of each pipe end through return.
func (c *installedChild) runStdio(ctx context.Context, input, output, image, control, stage *os.File) error {
	if input != nil {
		defer input.Close()
	}
	if output != nil && output != input {
		defer output.Close()
	}
	_, err := c.runExchange(ctx, nil, &installedChildPipes{input, output}, image, control, stage)
	return err
}

func (p *installedChildPipes) separate(image, control, stage *os.File) bool {
	if p.input == nil || p.output == nil {
		return false
	}
	in, err := p.input.Stat()
	if err != nil || in.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	out, err := p.output.Stat()
	if err != nil || out.Mode()&os.ModeNamedPipe == 0 || os.SameFile(in, out) {
		return false
	}
	for _, f := range []*os.File{image, control, stage} {
		st, err := f.Stat()
		if err != nil || os.SameFile(st, in) || os.SameFile(st, out) {
			return false
		}
	}
	for f, mode := range map[*os.File]int{p.input: unix.O_RDONLY, p.output: unix.O_WRONLY} {
		// ModeNamedPipe also describes filesystem FIFOs, which can be
		// reopened by another process after the original writer exits.
		var fs unix.Statfs_t
		if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.PIPEFS_MAGIC {
			return false
		}
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
		if err != nil || flags&unix.O_ACCMODE != mode {
			return false
		}
		if _, err := unix.FcntlInt(f.Fd(), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			return false
		}
	}
	return true
}

// Inherited stdin and stdout can be blocking and outside Go's poller.
// Register a nonblocking duplicate, restoring the shared status flags
// before returning the borrowed pipe. A duplicate above stderr also
// turns a disconnected reader into a write error instead of SIGPIPE.
func installedPipeIO(ctx context.Context, f *os.File, forward time.Time, mode int, transfer func(*os.File) error) (result error) {
	if upgradeReviewExpired(ctx) || f == nil || !time.Now().Before(forward) {
		return ErrRecoveryRequired
	}
	end, ok := ctx.Deadline()
	if !ok {
		return ErrRecoveryRequired
	}
	if forward.Before(end) {
		end = forward
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return ErrRecoveryRequired
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return ErrRecoveryRequired
	}
	fd := -1
	err = raw.Control(func(original uintptr) {
		if dup, e := unix.FcntlInt(original, unix.F_DUPFD_CLOEXEC, 3); e == nil {
			fd = dup
		}
	})
	if fd < 0 {
		return ErrRecoveryRequired
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var fs unix.Statfs_t
	if err != nil || e != nil || flags&unix.O_ACCMODE != mode ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PIPEFS_MAGIC || unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return ErrRecoveryRequired
	}
	pipe := os.NewFile(uintptr(fd), "installed upgrade pipe")
	defer func() {
		if flags&unix.O_NONBLOCK == 0 && unix.SetNonblock(fd, false) != nil {
			result = ErrRecoveryRequired
		}
		if pipe.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	if pipe.SetDeadline(end) != nil || upgradeReviewExpired(ctx) || !time.Now().Before(end) {
		return ErrRecoveryRequired
	}
	stop := context.AfterFunc(ctx, func() { pipe.SetDeadline(time.Now()) })
	defer stop()
	if upgradeReviewExpired(ctx) || transfer(pipe) != nil || upgradeReviewExpired(ctx) || !time.Now().Before(end) {
		return ErrRecoveryRequired
	}
	return nil
}

func readInstalledTicket(ctx context.Context, input *os.File, scope upgradeLaunchScope, trust string) ([]byte, error) {
	want := scope.admissionTicket(trust)
	if len(want) == 0 || len(want) > 128<<10 {
		return nil, ErrRecoveryRequired
	}
	err := installedPipeIO(ctx, input, scope.forward, unix.O_RDONLY, func(pipe *os.File) error {
		got, err := io.ReadAll(io.LimitReader(pipe, int64(len(want)+1)))
		if err != nil || !bytes.Equal(got, want) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return want, nil
}

func writeInstalledResponse(ctx context.Context, output *os.File, scope upgradeLaunchScope, plan string, terminal upgradegrant.Terminal) error {
	if len(plan) > maxJSON || !scope.confirms(plan, terminal) {
		return ErrRecoveryRequired
	}
	raw, err := json.Marshal(terminal)
	// Linux PIPE_BUF bounds this to one atomic write, including on timeout.
	if err != nil || len(raw) > 4096 {
		return ErrRecoveryRequired
	}
	return installedPipeIO(ctx, output, scope.forward, unix.O_WRONLY, func(pipe *os.File) error {
		n, err := pipe.Write(raw)
		if err != nil || n != len(raw) {
			return ErrRecoveryRequired
		}
		return nil
	})
}
