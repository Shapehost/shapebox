package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// This test-only launcher has no caller-supplied argv, stage handler or
// input. The read-only permit comparison ran during fixture provisioning.
// Every launch attempt spends the same lifetime as the original probe.
func launchWriterWire(prepared context.Context, r writerIntentReservation, v writerIntentTransport, permit writerJournalPermit,
	channels writerJournalChannels, dir, binary *os.File, image upgradeJournalStamp, arm func() error) (issued time.Time, result error) {
	var zero time.Time
	l := r.life
	if l == nil || l.lease == nil {
		return zero, ErrRecoveryRequired
	}
	if arm == nil || !writerJournalSandbox(l.scope) {
		// Still spend this launch attempt, without touching fixture files.
		prepared = nil
	}
	claim, err := permit.claim(prepared, r, v, dir, channels)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer claim.finish()
	ctx, ticket := claim.ctx, claim.ticket
	ok := func() bool {
		if !claim.intact() {
			return false
		}
		stamp, err := upgradeLauncherStamp(binary)
		now, valid := ownerDirectoryStamp(dir)
		until, held := supervisorDeadline(l.ctx, l.scope.reviewed, l.scope.boot)
		if err != nil || stamp != image || !valid || now.Dev != permit.pins.archive.Dev || now.Ino != permit.pins.archive.Ino ||
			!held || !until.Equal(l.scope.until) {
			return false
		}
		return claim.held()
	}
	fresh := func() bool {
		stamp, valid := ownerDirectoryStamp(dir)
		return valid && stamp == permit.pins.archive
	}
	if !ok() || !fresh() {
		return zero, ErrRecoveryRequired
	}
	parent, control, err := newUpgradeSupervisor(l.ctx, l.scope.reviewed, l.scope.boot)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer func() {
		if parent.Close() != nil || !l.live() {
			issued, result = zero, ErrRecoveryRequired
		}
	}()
	defer control.Close()
	socket, endpoint, err := newStageSocketPair()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer socket.Close()
	defer endpoint.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", writerWireCommand)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.ExtraFiles = []*os.File{binary, control, endpoint}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(ticket)
	var out, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	if !ok() || arm() != nil || !ok() || !fresh() || cmd.Start() != nil {
		return zero, ErrRecoveryRequired
	}
	waited := false
	defer func() {
		// Also reap on a refused packet or a fixture assertion in custody.
		if !waited {
			claim.cancel()
			socket.Close()
			cmd.Wait()
			l.waitedAt = time.Now().UTC()
		}
	}()
	a, b := control.Close(), endpoint.Close()
	if a != nil || b != nil || !ok() {
		return zero, ErrRecoveryRequired
	}
	pid := cmd.Process.Pid
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(fd)
	live := func() bool {
		var child unix.Stat_t
		n, err := supervisorPoll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, unix.Poll)
		return err == nil && n == 0 && unix.Stat("/proc/"+strconv.Itoa(pid)+"/exe", &child) == nil &&
			interruptedStamp(child) == image && writerWireIdle(ctx, socket)
	}
	// stageReceive checks the kernel credentials of this packet's sender,
	// not just the process that originally created the socketpair.
	raw, err := stageReceive(ctx, socket, pid)
	if err != nil || !writerWireValid(raw, ticket, pid) {
		return zero, ErrRecoveryRequired
	}
	check := func() error {
		if !live() || !ok() || !live() {
			return ErrRecoveryRequired
		}
		return nil
	}
	if check() != nil || !fresh() {
		return zero, ErrRecoveryRequired
	}
	started := time.Now().UTC()
	at, err := reserveTestJournal(ctx, r, v, permit, check)
	if err != nil || at.Location() != time.UTC || at.Before(started) || at.After(time.Now()) ||
		!at.Before(l.scope.forward) || check() != nil {
		return zero, ErrRecoveryRequired
	}
	reply, err := json.Marshal(writerWireAnswer{writerWireReply, hash(raw), at.Format(time.RFC3339Nano)})
	if err != nil || stageSend(ctx, socket, reply) != nil {
		return zero, ErrRecoveryRequired
	}
	// Keep both parent endpoints held through the last child-side check.
	// An exit, even with the exact diagnostic, cannot settle the attempt.
	err = cmd.Wait()
	waited = true
	l.waitedAt = time.Now().UTC()
	if err != nil || diagnostics.buf.Len() != 0 || out.buf.String() != writerWireObserved(ticket, pid, at) ||
		!writerWireEnded(ctx, socket) || !ok() || at.After(l.waitedAt) {
		return zero, ErrRecoveryRequired
	}
	return at, nil
}
