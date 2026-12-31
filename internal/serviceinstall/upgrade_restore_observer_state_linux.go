package serviceinstall

import (
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/installer"
	"golang.org/x/sys/unix"
)

// The independent observer borrows two directory pins for the entire
// restart. It neither takes the writer's DATA lock nor opens identity.json
// while the agent may be atomically replacing it.
type restoredObserverState struct {
	data, agent *os.File
}

func (s restoredObserverState) intact(proof upgradeHistoricalProof) bool {
	return s.intactForReport(proof, false)
}

// A completed forward publication retains its report. Only the parent
// readback may allow that name, and must verify its contents separately.
func (s restoredObserverState) intactForReport(proof upgradeHistoricalProof, published bool) bool {
	return s.intactInstallation(proof.Installed, proof.Host, published)
}

// The first grant has no historical authorization or intent timestamp.
func (s restoredObserverState) intactInstallation(installed Plan, h installer.Snapshot, published bool) bool {
	if s.data == nil || s.agent == nil || s.data.Name() != h.DataDir || h.DataDir != installed.Config.Installer.DataDir ||
		h.DataDevice != installed.Snapshot.DataDevice || h.DataInode != installed.Snapshot.DataInode {
		return false
	}
	defer runtime.KeepAlive(s)
	held, mount, ok := upgradeAgentLockParent(s.agent)
	if !ok {
		return false
	}
	// Check both the supervisor's descriptor and the current named path.
	// NO_XDEV on the agent lookup ties its mount to the DATA mount.
	fd, err := unix.Openat2(unix.AT_FDCWD, h.DataDir, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return false
	}
	named := os.NewFile(uintptr(fd), h.DataDir)
	defer named.Close()
	for _, root := range []*os.File{s.data, named} {
		var st unix.Stat_t
		if unix.Fstat(int(root.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || uint64(st.Dev) != h.DataDevice || st.Ino != h.DataInode {
			return false
		}
		files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		state, err := files.open(root, "service-agent", true)
		if err != nil {
			return false
		}
		defer state.Close()
		current, liveMount, valid := upgradeAgentLockParent(state)
		if !valid || liveMount != mount || current.Dev != held.Dev || current.Ino != held.Ino || !cleanUpgradeStart(state) ||
			!published && !upgradeAgentRecordAbsent(state, upgradeReportMarkerName) {
			return false
		}
	}
	return true
}
