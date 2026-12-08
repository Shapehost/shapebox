//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// The real backend reports an exit proof only after CheckpointExit recorded
// the identity it proved gone, and only while it is stopped and reaped.
func TestPersistentSessionCheckpointSourceExitRequiresCheckpointExit(t *testing.T) {
	id := checkpointRuntimeFixture("a", "b", "c")
	var _ exitedCheckpointSource = (*persistentSession)(nil)
	for name, s := range map[string]*persistentSession{
		"fresh":                  {},
		"stopped without proof":  {stopped: true, processExited: true},
		"proof but not stopped":  {processExited: true, checkpointExit: &id},
		"proof but not reaped":   {stopped: true, checkpointExit: &id},
		"checkpoint exit proved": {stopped: true, processExited: true, checkpointExit: &id},
	} {
		got, ok := s.checkpointSourceExit()
		want := name == "checkpoint exit proved"
		if ok != want || ok && got != id || !ok && got != (checkpoint.RuntimeIdentity{}) {
			t.Fatalf("%s: %v %+v", name, ok, got)
		}
	}
}

// checkpointExitSessionFixture is a real persistentSession over a real owned
// child (no VMM): exact launch record, pidfd and an owned cgroup directory, as
// CheckpointRuntimeIdentity and Stop inspect them.
func checkpointExitSessionFixture(t *testing.T, launchedTicks func(uint64) uint64, procs string) (*persistentSession, checkpoint.RuntimeIdentity) {
	t.Helper()
	work, prepared := ownershipFixture(t)
	image := filepath.Join(work, "image")
	if err := os.WriteFile(image, []byte("image"), 0600); err != nil {
		t.Fatal(err)
	}
	digest := generationDigest([]byte("image"))
	p := Profile{Workspace: work, RootFS: Artifact{Path: image, SHA256: digest}, DataDisk: Artifact{Path: image, SHA256: digest}}
	cg := filepath.Join(work, "cgroup")
	if err := os.Mkdir(cg, 0700); err != nil {
		t.Fatal(err)
	}
	if procs != "" {
		if err := os.WriteFile(filepath.Join(cg, "cgroup.procs"), []byte(procs), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := openOwnershipPath(cg, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		t.Fatal(err)
	}
	group, _, err := ownershipObjectFD(fd)
	unix.Close(fd)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/sh", "-c", "exec sleep 30")
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	pidfd, err := unix.PidfdOpen(command.Process.Pid, 0)
	if err != nil {
		command.Process.Kill()
		command.Wait()
		t.Fatal(err)
	}
	process, err := ownershipProcess(command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	prepared.Cgroup = group
	if err = writePersistentPrepared(work, prepared); err != nil {
		t.Fatal(err)
	}
	hash, _ := prepared.SHA256()
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{process.PID, launchedTicks(process.StartTicks)}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	if err = writePersistentLaunched(work, prepared, launched); err != nil {
		t.Fatal(err)
	}
	s := &persistentSession{p: p, id: prepared.OperationID, command: command, done: make(chan error, 1), pidfd: pidfd, jailfd: -1, work: work, cg: cg, cgOwned: true, ns: filepath.Join(work, "missing-netns"), ownership: prepared}
	t.Cleanup(func() {
		if !s.processExited {
			command.Process.Kill()
			s.beginOwnedWait()
			s.observeOwnedExit(5 * time.Second)
		}
		if s.pidfd >= 0 {
			unix.Close(s.pidfd)
		}
	})
	want := checkpoint.RuntimeIdentity{OperationID: prepared.OperationID, CommandSHA256: prepared.CommandSHA256, HostBootID: prepared.BootID, PID: process.PID, StartTicks: process.StartTicks, CgroupDevice: group.Device, CgroupInode: group.Inode}
	return s, want
}

// CheckpointExit on the real backend records exactly the identity it proved
// gone, and records nothing when the identity is not the launched process (a
// recycled PID or stale record) or when the owned cleanup is incomplete.
func TestPersistentSessionCheckpointExitRecordsOnlyProvenExit(t *testing.T) {
	same := func(v uint64) uint64 { return v }
	t.Run("proved", func(t *testing.T) {
		s, want := checkpointExitSessionFixture(t, same, "")
		if _, ok := s.checkpointSourceExit(); ok {
			t.Fatal("live session reported an exit proof")
		}
		got, err := s.CheckpointExit(context.Background())
		if err != nil || got != want {
			t.Fatalf("checkpoint exit %+v %v, want %+v", got, err, want)
		}
		proof, ok := s.checkpointSourceExit()
		if !ok || proof != want || !s.processExited || !s.stopped {
			t.Fatalf("recorded proof %v %+v exited=%v stopped=%v", ok, proof, s.processExited, s.stopped)
		}
		if _, err = os.Lstat(s.cg); !os.IsNotExist(err) {
			t.Fatal("owned cgroup retained", err)
		}
	})
	t.Run("recycled_pid_identity", func(t *testing.T) {
		s, _ := checkpointExitSessionFixture(t, func(v uint64) uint64 { return v + 1 }, "")
		if _, err := s.CheckpointExit(context.Background()); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("foreign process identity accepted", err)
		}
		if _, ok := s.checkpointSourceExit(); ok || s.checkpointExit != nil || s.stopped || s.processExited {
			t.Fatal("refused identity recorded or stopped", s.stopped, s.processExited)
		}
		// pidfdExited retries EINTR: before LNX-23 a signal pending on this
		// thread made the live child look signalled.
		if exited, err := pidfdExited(s.pidfd, nil); err != nil || exited {
			t.Fatal("refused identity signalled the process", exited, err)
		}
	})
	t.Run("cleanup_incomplete", func(t *testing.T) {
		s, _ := checkpointExitSessionFixture(t, same, "1\n")
		if _, err := s.CheckpointExit(context.Background()); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("occupied cgroup accepted", err)
		}
		if _, ok := s.checkpointSourceExit(); ok || s.checkpointExit != nil || s.stopped {
			t.Fatal("incomplete stop recorded an exit proof")
		}
	})
}
