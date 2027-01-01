//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet && ins01crash

package serviceinstall

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// INS01CrashAtSwap is restricted to the approved disposable rehearsal.
// The command peer binds its separate action to the plan and all roles.
// Only the direct parent's authenticated, blocked installer is eligible.
// No other process or caller-provided identifier can be selected.
func INS01CrashAtSwap(ctx context.Context, in INS01LaunchInput, approved func(string) bool) (INS01Interrupted, string) {
	return ins01InterruptAfterSwap(ctx, in, approved, ins01StopTestInstaller)
}

func ins01StopTestInstaller(ctx context.Context, s *ins01LaunchSession) bool {
	if s == nil || upgradeReviewExpired(ctx) || s.guard(ctx, true) != nil || s.timeline == nil || !s.timeline.holds(ctx) {
		return false
	}
	h := s.holder.Load()
	stage, _ := ctx.Value(stageGuardKey{}).(*stageObserver)
	if h == nil || h.pid <= 1 || stage == nil || stage != h.stage.Load() || stage != s.timeline.stage.Load() || len(stage.times) != 7 ||
		!stage.admissionClosed.Load() || !stage.files.swapped || stage.files.restored || stage.candidateFrom != 0 || stage.helperFrom != 0 ||
		s.process == nil || s.process.Name() != "INS01 relay peer" || !s.relay.processes(os.Getpid(), h.pid) {
		return false
	}
	defer runtime.KeepAlive(s.process)
	fd := int(s.process.Fd())
	if !ins01DirectChild(fd, h.pid) || s.guard(ctx, true) != nil || !s.timeline.holds(ctx) || upgradeReviewExpired(ctx) {
		return false
	}
	// No PID lookup or fallback. A successful send is not an exit witness.
	if unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0) != nil {
		return false
	}
	return ins01ObserveInstallerExit(fd, h.pid)
}

// WNOWAIT preserves the ordinary launcher's exclusive ownership of Wait.
// Before dispatch it must report a live, waitable child with the same PID
// as the independently authenticated relay peer.
func ins01DirectChild(fd, pid int) bool {
	if fd < 0 || pid <= 1 || pid == os.Getpid() {
		return false
	}
	info, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil || len(info) > 4096 {
		return false
	}
	found := false
	for line := range strings.SplitSeq(string(info), "\n") {
		if strings.HasPrefix(line, "Pid:") {
			if found || line != "Pid:\t"+strconv.Itoa(pid) {
				return false
			}
			found = true
		}
	}
	var status unix.Siginfo
	return found && unix.Waitid(unix.P_PIDFD, fd, &status, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil) == nil && status.Signo == 0
}

func ins01ObserveInstallerExit(fd, pid int) bool {
	// The relay can close as soon as the child exits. Its cancellation
	// must not cancel the original parent's bounded, read-only wait.
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		var status unix.Siginfo
		err := unix.Waitid(unix.P_PIDFD, fd, &status, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if status.Signo == 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		const childKilled = 2 // CLD_KILLED
		if status.Signo != int32(unix.SIGCHLD) || status.Code != childKilled {
			return false
		}
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		return err == nil && ins01CrashStatus(string(raw), pid, os.Getpid()) && time.Now().Before(until)
	}
	return false
}

// Linux proc stat field 52 carries the wait status. The command name
// in field 2 may itself contain spaces and closing parentheses.
func ins01CrashStatus(stat string, pid, parent int) bool {
	if len(stat) > 4096 || pid <= 1 || parent <= 1 || pid == parent || !strings.HasPrefix(stat, strconv.Itoa(pid)+" (") {
		return false
	}
	cut := strings.LastIndex(stat, ") ")
	if cut < 0 {
		return false
	}
	fields := strings.Fields(stat[cut+2:])
	return len(fields) == 50 && fields[0] == "Z" && fields[1] == strconv.Itoa(parent) && fields[49] == strconv.Itoa(int(unix.SIGKILL))
}
