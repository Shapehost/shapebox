//go:build linux

package hostruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"golang.org/x/sys/unix"
)

func snapshotResumeFixture(t *testing.T) (*PersistentManager, SnapshotCommand, PersistentOwnership) {
	t.Helper()
	block := cleanSuperblockFixture()
	binary.LittleEndian.PutUint32(block[4:], (64<<20)/4096)
	sealSuperblockFixture(block)
	fs, err := offlineExt4Superblock(block, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	opts := checkpointFixtureOptions{profileArtifacts: true, profile: func(p *Profile, _ *SuspendCommand) {
		p.UID, p.GID = 61001, 61001
	}}
	m, st, stop := checkpointStoppedFixture(t, opts, func(st PersistentStatus, stop string) *ShutdownEvidence {
		e := shutdownTestEvidence(st)
		e.StopOperationID = stop
		req := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: stop, StartOperationID: st.OperationID, StartCommandSHA256: st.CommandSHA256, GuestBootID: st.GuestBootID, AgentEpoch: e.AgentEpoch}
		e.RequestSHA256 = req.SHA256()
		e.RootFilesystem, e.DataFilesystem = &fs, &fs
		return &e
	})
	c := snapshotTestCommand()
	c.ProjectID, c.SourceNodeID = c.SourceMachineID, "lab"
	c.SourceGeneration, c.SourceAssignmentID = 2, strings.Repeat("e", 32)
	c.SourceStartOperationID, c.SourceStartCommandSHA256 = st.OperationID, st.CommandSHA256
	c.RuntimeProfile, c.RuntimeProfileSHA256 = st.RuntimeProfile, st.RuntimeProfileSHA256
	c.StopOperationID, c.ShutdownEvidenceSHA256 = stop, ShutdownEvidenceSHA256(*st.Shutdown)
	if !c.Valid() || c.SourceStartOperationID == c.DiskOwnerOperationID {
		t.Fatal("invalid snapshot command")
	}
	dir := filepath.Join(m.p.Workspace, persistentJournalName)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	started := observationFixture()
	started.OperationID, started.CommandSHA256 = c.DiskOwnerOperationID, c.KernelSHA256
	started.ProfileSHA256 = profileHash(m.p)
	started.RuntimeProfile, started.RuntimeProfileSHA256 = m.p.RuntimeProfile, m.p.RuntimeProfileSHA256
	intent := PersistentStatus{Version: 1, Scope: started.Scope, State: "starting", OperationID: started.OperationID, CommandSHA256: started.CommandSHA256, StartedAt: started.StartedAt, ProfileSHA256: started.ProfileSHA256, RuntimeProfile: started.RuntimeProfile, RuntimeProfileSHA256: started.RuntimeProfileSHA256, NetworkMode: started.NetworkMode}
	if err = writeExclusive(dir, started.OperationID+".intent.json", intent); err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, started.OperationID+".started.json", started); err != nil {
		t.Fatal(err)
	}
	lock, err := m.snapshotLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	_, owned := ownershipFixture(t)
	g, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	r := g.resumed[st.OperationID].Runtime
	owned.BootID = r.HostBootID
	owned.Cgroup = ObjectIdentity{Device: r.CgroupDevice, Inode: r.CgroupInode}
	// Only the resumed jail exists. Reading the original owner instead must fail.
	jail, err := makeRestartJail(m.p, st.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(jail)
	owned.OperationID, owned.CommandSHA256 = st.OperationID, st.CommandSHA256
	owned.ProfileSHA256, owned.RuntimeProfileSHA256 = st.ProfileSHA256, st.RuntimeProfileSHA256
	owned.RootSize, owned.DataSize = 64<<20, 64<<20
	owned.Jail, _, err = ownershipObjectFD(jail)
	if err != nil {
		t.Fatal(err)
	}
	for name, obj := range map[string]*ObjectIdentity{"root.ext4": &owned.RootDisk, "data.ext4": &owned.DataDisk} {
		fd, err := unix.Openat(jail, name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err = unix.Ftruncate(fd, owned.RootSize); err != nil {
			t.Fatal(err)
		}
		if _, err = unix.Pwrite(fd, block, 1024); err != nil {
			t.Fatal(err)
		}
		if err = unix.Fchown(fd, int(m.p.UID), int(m.p.GID)); err != nil {
			t.Fatal(err)
		}
		if *obj, _, err = ownershipObjectFD(fd); err != nil {
			t.Fatal(err)
		}
	}
	if err = writePersistentPrepared(m.p.Workspace, owned); err != nil {
		t.Fatal(err)
	}

	hash, err := owned.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: st.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{PID: r.PID, StartTicks: r.StartTicks}, Executable: ObjectIdentity{Device: 2, Inode: 3}, LaunchedAt: st.StartedAt}
	if err = writePersistentLaunched(m.p.Workspace, owned, launch); err != nil {
		t.Fatal(err)
	}
	return m, c, owned
}

func TestSnapshotStoppedWarmResume(t *testing.T) {
	m, c, _ := snapshotResumeFixture(t)
	ctx := context.Background()
	check := func(t *testing.T, c SnapshotCommand, accept bool) {
		t.Helper()
		lock, err := m.snapshotLock()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		st, err := m.snapshotStopped(ctx, lock, c)
		if accept && (err != nil || st.OperationID != c.SourceStartOperationID) || !accept && err == nil {
			t.Fatalf("want accepted=%t, got operation %q, err %v", accept, st.OperationID, err)
		}
	}
	check(t, c, true) // reopened manager
	var err error
	m.lock, err = persistentProfileLock(m.p)
	if err != nil {
		t.Fatal(err)
	}
	defer m.lock.Close()
	check(t, c, true) // the manager still holds the exclusive checkpoint lock
	if other, err := persistentProfileLock(m.p); !errors.Is(err, ErrBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal("snapshot released the manager lock", err)
	}
	for name, change := range map[string]func(*SnapshotCommand){
		"owner":      func(q *SnapshotCommand) { q.DiskOwnerOperationID = q.SourceStartOperationID },
		"generation": func(q *SnapshotCommand) { q.SourceGeneration++ },
		"assignment": func(q *SnapshotCommand) { q.SourceAssignmentID = q.SourceMachineID },
		"machine":    func(q *SnapshotCommand) { q.SourceMachineID = q.SourceStartOperationID },
		"command":    func(q *SnapshotCommand) { q.SourceStartCommandSHA256 = q.KernelSHA256 },
		"evidence":   func(q *SnapshotCommand) { q.ShutdownEvidenceSHA256 = q.KernelSHA256 },
		"stop":       func(q *SnapshotCommand) { q.StopOperationID = q.SourceMachineID },
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			change(&q)
			check(t, q, false)
		})
	}
	if err = os.Remove(filepath.Join(m.p.Workspace, checkpointJournalName, c.SourceStartOperationID+".resume-exited.json")); err != nil {
		t.Fatal(err)
	}
	check(t, c, false)
}

func TestSnapshotWarmResumeDisks(t *testing.T) {
	m, c, owned := snapshotResumeFixture(t)
	lock, err := m.snapshotLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx := context.Background()
	st, err := m.snapshotStopped(ctx, lock, c)
	if err != nil {
		t.Fatal(err)
	}
	root, data, err := snapshotSourceSeals(ctx, m.p, st)
	if err != nil || root.Inode != owned.RootDisk.Inode || data.Inode != owned.DataDisk.Inode {
		t.Fatal("resumed disks not sealed", err)
	}
	st.Shutdown.RootFilesystem.SuperblockSHA256 = strings.Repeat("0", 64)
	if _, _, err = snapshotSourceSeals(ctx, m.p, st); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("changed superblock accepted", err)
	}
}

func TestSnapshotWarmResumeRequiresOriginalStartAndLaunch(t *testing.T) {
	for _, name := range []string{"intent", "started", "conflicting-stop", "launched", "deleting"} {
		t.Run(name, func(t *testing.T) {
			m, c, _ := snapshotResumeFixture(t)
			lock, err := m.snapshotLock()
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			switch name {
			case "intent", "started":
				err = os.Remove(filepath.Join(m.p.Workspace, persistentJournalName, c.DiskOwnerOperationID+"."+name+".json"))
			case "conflicting-stop":
				err = writeExclusive(filepath.Join(m.p.Workspace, persistentJournalName), c.DiskOwnerOperationID+".stopped.json", stoppedObservation(observationFixture()))
			case "launched":
				err = os.Remove(filepath.Join(m.p.Workspace, "persistent-ownership", c.SourceStartOperationID+".launched.json"))
			case "deleting":
				err = os.Mkdir(filepath.Join(m.p.Workspace, "checkpoint-deletions"), 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.snapshotStopped(context.Background(), lock, c); err == nil {
				t.Fatal("incomplete or conflicting history accepted")
			}
		})
	}
}
