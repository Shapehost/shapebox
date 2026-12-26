package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// runChild owns the channels and wait. Only the stage socket transfers to
// serve. The caller retains the executable and the service grant through
// return. No installed command is exposed until provisioning is available.
func (l *installedLifetime) runChild(binary *os.File, args []string, input []byte,
	serve func(context.Context, installedStagePeer) error, reply func(int, []byte) bool) (result error) {
	if !l.started.CompareAndSwap(false, true) || serve == nil || reply == nil || len(args) == 0 || len(input) > 128<<10 || l.intact(l.forward) != nil {
		return ErrRecoveryRequired
	}
	stamp, err := upgradeLauncherStamp(binary)
	if err != nil {
		return ErrRecoveryRequired
	}
	parent, child, err := newUpgradeSupervisor(l.ctx, l.scope.reviewed, l.scope.boot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if parent.Close() != nil || !l.live() {
			result = ErrRecoveryRequired
		}
	}()
	defer child.Close()
	socket, stage, err := newStageSocketPair()
	if err != nil {
		return ErrRecoveryRequired
	}
	defer stage.Close()
	defer socket.Close()
	intact := func() bool {
		if l.intact(l.ctx) != nil {
			return false
		}
		current, e := upgradeLauncherStamp(binary)
		until, ok := supervisorDeadline(l.ctx, l.scope.reviewed, l.scope.boot)
		if !ok || !until.Equal(l.scope.until) || e != nil || current != stamp {
			l.cancel()
			return false
		}
		return l.live()
	}
	cmd := exec.CommandContext(l.ctx, "/proc/self/fd/3", args...)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{binary, child, stage}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	var out, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	if !intact() || upgradeReviewExpired(l.forward) || cmd.Start() != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if cmd.ProcessState == nil {
			socket.Close()
			cmd.Wait()
		}
	}()
	channelErr, stageErr := child.Close(), stage.Close()
	admitted := channelErr == nil && stageErr == nil && intact() && !upgradeReviewExpired(l.forward)
	if admitted {
		admitted = serve(l.forward, installedStagePeer{socket: socket, binary: binary, pid: cmd.Process.Pid}) == nil
	}
	// Wake a child whose observer refused the exchange. Its supervision
	// remains valid through bounded thaw even after forward time runs out.
	socket.Close()
	beforeWait := intact()
	waitErr := cmd.Wait()
	afterWait := intact()
	if waitErr != nil || diagnostics.buf.Len() != 0 || !reply(cmd.Process.Pid, out.buf.Bytes()) ||
		!admitted || !beforeWait || !afterWait || l.intact(l.forward) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
