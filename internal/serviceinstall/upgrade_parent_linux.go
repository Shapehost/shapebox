package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Only the error determines admission. The separate exit flag reports
// whether a clean child acknowledged its own work, even on stage refusal.
// runChild owns the channels and wait. Only the stage socket transfers to
// serve. The caller retains the executable and the service grant through
// return. No installed command is exposed until provisioning is available.
func (l *installedLifetime) runChild(binary *os.File, args []string, input []byte,
	serve func(context.Context, installedStagePeer) error, expected string) (cleanExit bool, result error) {
	l.mu.Lock()
	if l.started || !l.live() {
		l.mu.Unlock()
		return false, ErrRecoveryRequired
	}
	l.started, l.running = true, true
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.running = false
		l.mu.Unlock()
	}()
	if serve == nil || expected == "" || len(args) == 0 || len(input) > 128<<10 || l.intact(l.forward) != nil {
		return false, ErrRecoveryRequired
	}
	stamp, err := upgradeLauncherStamp(binary)
	if err != nil {
		return false, ErrRecoveryRequired
	}
	parent, child, err := newUpgradeSupervisor(l.ctx, l.scope.reviewed, l.scope.boot)
	if err != nil {
		return false, ErrRecoveryRequired
	}
	defer func() {
		if parent.Close() != nil || !l.live() {
			result = ErrRecoveryRequired
		}
	}()
	defer child.Close()
	socket, stage, err := newStageSocketPair()
	if err != nil {
		return false, ErrRecoveryRequired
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
		return false, ErrRecoveryRequired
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
		admitted = serve(l.forward, installedStagePeer{lifetime: l, socket: socket, binary: binary, pid: cmd.Process.Pid}) == nil
	}
	// Wake a child whose observer refused the exchange. Its supervision
	// remains valid through bounded thaw even after forward time runs out.
	socket.Close()
	beforeWait := intact()
	waitErr := cmd.Wait()
	afterWait := intact()
	cleanExit = waitErr == nil && diagnostics.buf.Len() == 0 && out.buf.String() == expected
	if !cleanExit || !admitted || !beforeWait || !afterWait || l.intact(l.forward) != nil {
		return cleanExit, ErrRecoveryRequired
	}
	return cleanExit, nil
}
