//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ins01HealthPath = "/root/ins01vm/launch-health"
	ins01FreezePath = "/root/ins01vm/launch-freeze"
)

func ins01PrivateDir(path string) (*os.File, error) {
	switch path {
	case ins01HealthPath, ins01FreezePath, ins01OwnerPath, ins01LeaseSocketDir, ins01IntentPath, "/root/ins01vm/launch-reboot":
	default:
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), path)
	if _, ok := ownerDirectoryStamp(f); !ok {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	return f, nil
}

type INS01OpenInstaller func(context.Context, INS01ChildChannels, string) (INS01InstallerLinks, error)

func ins01InstallerGuest(args []string) bool {
	if !INS01EligiblePair || len(args) != 1 || args[0] != installedUpgradeChildCommand || len(os.Environ()) != 0 ||
		os.Geteuid() != 0 || os.Getuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	for fd, kind := range []uint32{unix.S_IFIFO, unix.S_IFIFO, 0, unix.S_IFREG, unix.S_IFSOCK, unix.S_IFSOCK} {
		if kind != 0 && !inheritedUpgradeFile(fd, kind) {
			return false
		}
	}
	cwd, err := os.Getwd()
	group, e := os.Getgroups()
	host, h := os.Hostname()
	if err != nil || cwd != "/" || e != nil || len(group) != 0 || h != nil || host != "shapebox-ins01-r1" {
		return false
	}
	for path, want := range map[string]string{
		"/proc/1/comm":                   "systemd\n",
		"/sys/class/net/edge0/address":   "52:54:00:ab:4a:32\n",
		"/sys/class/net/sbpeer0/address": "52:54:00:ab:4a:33\n",
	} {
		body, err := os.ReadFile(path)
		if err != nil || string(body) != want {
			return false
		}
	}
	serial, err := os.ReadFile("/sys/class/dmi/id/product_serial")
	return err == nil && regexp.MustCompile("^install-[0-9a-f]{24}\n$").Match(serial)
}

// INS01RunInstaller is only reachable by the tagged test image under its
// authenticated direct parent. A channel never selects a path, executable,
// credential or fallback mode. The production child consumes its own ticket.
func INS01RunInstaller(args []string, keys INS01ChildKeys, open INS01OpenInstaller) (result error) {
	if open == nil || !keys.valid() || !ins01InstallerGuest(args) {
		return ErrRecoveryRequired
	}
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Minute)
	defer stop()
	ctx, err := ins01GenerationContext(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	release := func(f *os.File) {
		if f.Close() != nil {
			result = ErrRecoveryRequired
		}
	}
	root, err := ins01PrivateDir(ins01LeaseSocketDir)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer release(root)
	pin, err := pinINS01Relay(root)
	if err != nil {
		return ErrRecoveryRequired
	}
	socket, err := pin.connect(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer release(socket)
	relay, pid, err := pin.authorize(ctx, socket, true)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer release(pid)
	x := newINS01Exchange(relay)
	init, err := x.start(ctx, keys)
	if err != nil {
		return ErrRecoveryRequired
	}
	owner, err := ins01PrivateDir(ins01OwnerPath)
	if err != nil {
		return x.refuse(ctx, init.Instruction.Reviewed, "child-owner")
	}
	defer release(owner)
	guard, err := init.watch(ctx, relay, owner)
	if err != nil {
		return x.refuse(ctx, init.Instruction.Reviewed, "child-watch")
	}
	launch, cancel := context.WithDeadline(ctx, init.Instruction.Forward)
	defer cancel()
	if why := init.invoke(launch, guard, x, open, args); why != "" {
		return x.refuse(launch, init.Instruction.Reviewed, why)
	}
	if x.closeWitnesses(launch, init.Instruction.Reviewed) != nil || guard.check(launch) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

func (v ins01Start) invoke(ctx context.Context, w *ins01SlotWatch, x *ins01Exchange, open INS01OpenInstaller, args []string) (result string) {
	plan, err := LoadPlan(ins01PlanFile)
	if err != nil || w.check(ctx) != nil {
		return "child-plan"
	}
	dirs, err := openINS01LaunchRoots(ctx, plan)
	if err != nil {
		return "child-directories"
	}
	defer func() {
		if dirs.close() != nil && result == "" {
			result = "child-close"
		}
	}()
	var worker ins01WorkerHold
	defer func() {
		if worker.close() != nil && result == "" {
			result = "child-close"
		}
	}()
	child, source, why := v.Instruction.reconstruct(ctx, dirs, &worker, w.check, x.forward)
	if why != "" {
		return why
	}
	defer func() {
		if source.close() != nil && result == "" {
			result = "child-close"
		}
	}()
	release := func(f *os.File) {
		if f.Close() != nil && result == "" {
			result = "child-close"
		}
	}
	health, err := ins01PrivateDir(ins01HealthPath)
	if err != nil {
		return "child-health"
	}
	defer release(health)
	freeze, err := ins01PrivateDir(ins01FreezePath)
	if err != nil {
		return "child-freeze"
	}
	defer release(freeze)
	a, e := freezeDirectoryStamp(freeze, false)
	b, f := freezeDirectoryStamp(health, false)
	if e != nil || f != nil || a.Dev == b.Dev && a.Ino == b.Ino || w.check(ctx) != nil {
		return "child-dirs"
	}
	links, err := open(ctx, v.Channels, v.Instruction.Pair)
	if err != nil || links.Installer.Listener == nil {
		return "child-open"
	}
	defer links.Installer.Listener.Close()
	channels, err := links.bind(ctx, v.Instruction, health)
	if err != nil || w.check(ctx) != nil || child.attempt.observation == nil {
		return "child-bind"
	}
	in := child.attempt.observation.input
	guard := &ins01StageHolders{pid: os.Getpid(), state: in.state, reviewed: v.Instruction.Reviewed, live: in.protected}
	barrier := &ins01InstallerBarrier{guard: guard, exchange: x}
	if INS01RollbackPair {
		ctx = context.WithValue(ctx, ins01RollbackInstallerKey{}, barrier)
	}
	child.attempt.exclusive = barrier.exclusive
	child.attempt.freezeDir = freeze
	child.attempt.observation.channels = channels
	child.attempt.observation.protect = guard.check
	trace := new(admissionTrace)
	ctx = context.WithValue(ctx, admissionTraceKey{}, trace)
	if !barrier.transportExit(ctx, child.runInherited(ctx, args)) {
		switch {
		case worker.lost.Load():
			return "child-worker"
		case guard.lost.Load():
			return "child-lock"
		case barrier.lost.Load():
			return "child-exclusive"
		case !INS01RollbackPair && barrier.passed.Load():
			w := barrier.window.Load()
			if w == nil || !w.entered.Load() {
				return "child-window"
			}
			if !w.confirmed.Load() {
				return "child-qualification"
			}
			return "child-publication"
		case guard.stage.Load() != nil:
			if reason := trace.first.Load(); reason != nil && ins01ChildFailure(*reason) {
				return *reason
			}
			return "child-stage"
		case barrier.entered.Load():
			return "child-preflight"
		default:
			return "child-inherited"
		}
	}
	if !barrier.passed.Load() || !INS01RollbackPair && (barrier.window.Load() == nil || !barrier.window.Load().confirmed.Load()) || barrier.lost.Load() || guard.lost.Load() || guard.stage.Load() == nil || guard.agent.Load() == nil || !worker.intact(ctx) || !source.intact(ctx) || w.check(ctx) != nil {
		return "child-barrier"
	}
	return ""
}
