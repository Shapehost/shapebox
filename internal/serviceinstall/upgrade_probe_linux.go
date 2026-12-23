package serviceinstall

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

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
	var zero localhelper.ProbeResponse
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || pid <= 1 || pid > 1<<31-1 || binary == nil {
		return zero, ErrRecoveryRequired
	}
	var before, after unix.Stat_t
	if unix.Fstat(int(binary.Fd()), &before) != nil || before.Uid != 0 || before.Gid != 0 || before.Nlink != 1 ||
		(before.Mode != unix.S_IFREG|0555 && before.Mode != unix.S_IFREG|0755) || before.Size <= 0 || before.Size > 512<<20 {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "__stopped-helper-probe", strconv.Itoa(pid))
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: UID, Gid: GID, Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	var out boundedOutput
	// Expose Write only so io.Copy cannot use the embedded Buffer.ReadFrom.
	cmd.Stdout = struct{ io.Writer }{&out}
	var response localhelper.ProbeResponse
	if cmd.Run() != nil || upgradeReviewExpired(ctx) || unix.Fstat(int(binary.Fd()), &after) != nil ||
		interruptedStamp(before) != interruptedStamp(after) || !canonicalUpgradeRecord(out.String(), &response) {
		return zero, ErrRecoveryRequired
	}
	return response, nil
}
