//go:build linux && launchfixture

package hostruntime

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// In an isolated container the test binary itself occupies /firecracker.
// The child shares that root so the production writer can check its real
// executable, pidfd, process start ticks, network namespace and cgroup.
func TestStopVerificationLiveLaunch(t *testing.T) {
	check := func(err error) { t.Helper(); ownershipMust(t, err) }
	if os.Getenv("SHAPEBOX_LAUNCH_FIXTURE_CHILD") == "1" {
		_, err := io.Copy(io.Discard, os.Stdin)
		check(err)
		return
	}
	exe, err := os.Executable()
	check(err)
	if exe != "/firecracker" || os.Geteuid() != 0 {
		t.Fatal("requires the isolated launch fixture in docs/design/authorized-stop-retry.md")
	}
	ws, o := ownershipFixture(t)
	lock, err := persistentLock(ws)
	check(err)
	defer lock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestStopVerificationLiveLaunch$")
	cmd.Env = []string{"SHAPEBOX_LAUNCH_FIXTURE_CHILD=1", "TMPDIR=" + os.TempDir()}
	input, err := cmd.StdinPipe()
	check(err)
	defer input.Close()
	check(cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	pid := cmd.Process.Pid
	proc := "/proc/" + strconv.Itoa(pid)
	pidfd, err := unix.PidfdOpen(pid, 0)
	check(err)
	defer unix.Close(pidfd)
	root, err := os.Open("/")
	check(err)
	defer root.Close()
	o.Jail, _, err = ownershipObjectFD(int(root.Fd()))
	check(err)
	o.Namespace, _, err = ownershipProcObject(proc+"/ns/net", unix.O_RDONLY)
	check(err)
	const cg = "/sys/fs/cgroup"
	o.Cgroup, _, err = ownershipProcObject(cg, unix.O_DIRECTORY)
	check(err)
	o.PreparedAtUTC = time.Now().UTC()
	s := &persistentSession{id: o.OperationID, p: Profile{Workspace: ws}, ownership: o,
		command: cmd, proc: proc, pidfd: pidfd, jailfd: int(root.Fd()), cg: cg}
	identity, err := ownershipProcess(pid)
	check(err)
	executable, _, err := ownershipProcObject(proc+"/exe", unix.O_PATH)
	check(err)
	// A live identity alone is insufficient. Without the prepared record
	// the publication must fail and leave the in-memory slot empty.
	if err := s.recordLaunchedOwnership(); err == nil || s.launched != (LaunchedOwnership{}) {
		t.Fatal("retained a launch without durable ownership")
	}
	check(writePersistentPrepared(ws, o))
	check(s.recordLaunchedOwnership())
	check(input.Close())
	check(cmd.Wait())

	p := stopVerificationPin{session: s, lock: lock, manager: &PersistentManager{p: s.p}, owner: &stopOwnerPin{prepared: o}}
	p.launch, err = p.readLaunchLocked()
	check(err)
	if s.launched.Process != identity || s.launched.Executable != executable ||
		s.launched.LaunchedAt != p.launch.launch.LaunchedAt || s.launched != p.launch.launch ||
		!p.launchMatchesLocked() || !p.recheckLaunchLocked() {
		t.Fatal("live launch did not match the retained record after exit")
	}
}
