package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"golang.org/x/sys/unix"
)

// Re-execute only the operator's running CLI. Neither journal contents
// nor the installed node release select code for this observation.
func stoppedHelperProbe(ctx context.Context, pid int) (localhelper.ProbeResponse, error) {
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return localhelper.ProbeResponse{}, ErrRecoveryRequired
	}
	defer binary.Close()
	return runUpgradeNodeProbe(ctx, pid, binary)
}

func runUpgradeNodeProbe(ctx context.Context, pid int, binary *os.File) (localhelper.ProbeResponse, error) {
	raw, err := readUpgradeObservation(ctx, pid, binary, UpgradeProbeSnapshot)
	var response localhelper.ProbeResponse
	if err != nil || !canonicalUpgradeRecord(raw, &response) {
		return localhelper.ProbeResponse{}, ErrRecoveryRequired
	}
	return response, nil
}

// runningHelperGeneration samples the listener as the node account. The
// caller must pin the live service process and compare the generation with
// the authorized release. A valid observation alone cannot establish health.
func runningHelperGeneration(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	defer binary.Close()
	return runUpgradeGenerationProbe(ctx, pid, binary)
}

func runUpgradeGenerationProbe(ctx context.Context, pid int, binary *os.File) (hostruntime.GenerationObservation, error) {
	raw, err := readUpgradeObservation(ctx, pid, binary, UpgradeProbeGeneration)
	if err != nil {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	return parseUpgradeGeneration(ctx, raw)
}

func parseUpgradeGeneration(ctx context.Context, raw string) (hostruntime.GenerationObservation, error) {
	var g hostruntime.GenerationObservation
	if !canonicalUpgradeRecord(raw, &g) || !g.Valid() || !g.Generation.ValidQualificationGeneration() || upgradeReviewExpired(ctx) {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	return g, nil
}

// stoppedHelperStack samples only the stack. The installer must independently
// check resource continuity and verify the full running generation before release.
func stoppedHelperStack(ctx context.Context, pid int) (hostruntime.StoppedStackObservation, error) {
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return hostruntime.StoppedStackObservation{}, ErrRecoveryRequired
	}
	defer binary.Close()
	return runUpgradeStoppedStackProbe(ctx, pid, binary)
}

func runUpgradeStoppedStackProbe(ctx context.Context, pid int, binary *os.File) (hostruntime.StoppedStackObservation, error) {
	raw, err := readUpgradeObservation(ctx, pid, binary, UpgradeProbeStoppedStack)
	if err != nil {
		return hostruntime.StoppedStackObservation{}, ErrRecoveryRequired
	}
	return parseUpgradeStoppedStack(ctx, raw)
}

func parseUpgradeStoppedStack(ctx context.Context, raw string) (hostruntime.StoppedStackObservation, error) {
	var stack hostruntime.StoppedStackObservation
	if !canonicalUpgradeRecord(raw, &stack) || !stack.Valid() || upgradeReviewExpired(ctx) {
		return hostruntime.StoppedStackObservation{}, ErrRecoveryRequired
	}
	return stack, nil
}

func readUpgradeObservation(ctx context.Context, pid int, binary *os.File, command UpgradeProbeCommand) (string, error) {
	if !command.Valid() || upgradeReviewExpired(ctx) || os.Geteuid() != 0 || pid <= 1 || pid > 1<<31-1 || binary == nil {
		return "", ErrRecoveryRequired
	}
	var before, after unix.Stat_t
	if unix.Fstat(int(binary.Fd()), &before) != nil || before.Uid != 0 || before.Gid != 0 || before.Nlink != 1 ||
		(before.Mode != unix.S_IFREG|0555 && before.Mode != unix.S_IFREG|0755) || before.Size <= 0 || before.Size > 512<<20 {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", string(command), strconv.Itoa(pid))
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: UID, Gid: GID, Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	var out boundedOutput
	cmd.Stdout = &out
	if cmd.Run() != nil || upgradeReviewExpired(ctx) || unix.Fstat(int(binary.Fd()), &after) != nil ||
		interruptedStamp(before) != interruptedStamp(after) {
		return "", ErrRecoveryRequired
	}
	return out.buf.String(), nil
}
