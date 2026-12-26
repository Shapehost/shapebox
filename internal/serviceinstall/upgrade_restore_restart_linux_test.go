package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func legacyRestartData(t *testing.T, f *upgradeFixture) *os.File {
	t.Helper()
	data := newUpgradeJournal(t, 0).data
	root := data.Name()
	journalOK(t, os.Chmod(root, 0700))
	var st unix.Stat_t
	journalOK(t, unix.Fstat(int(data.Fd()), &st))
	p := &f.e.Installed
	p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
	p.Snapshot.DataDevice, p.Snapshot.DataInode = uint64(st.Dev), st.Ino
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, *p, f.a.NodeID))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	*p = sealFixture(*p)
	f.e.Host = p.Snapshot
	f.e.Host.ObservedAt = f.now
	f.b.FromPlanSHA256 = p.Digest
	return data
}

func legacyRestartWriter(t *testing.T, f *upgradeFixture, n int, data *os.File) (*restoredSwap, *terminalStage, string) {
	t.Helper()
	root := data.Name()
	install := filepath.Join(root, "service-install")
	journalOK(t, os.WriteFile(filepath.Join(install, "intent.json"), installIntentBytes(f.e.Installed), 0600))
	journalOK(t, os.WriteFile(filepath.Join(install, "complete.json"), []byte(f.initial.Completion), 0600))

	// Signing the linked prefix refreshes the fixture binding. Keep the
	// independently supplied caller's plan unchanged.
	copyFixture := *f
	prior, tail := interruptedUpgradeFixture(t, &copyFixture, n)
	addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
	journalOK(t, checkUpgradeRollbackIntent(prior, tail))
	dir := filepath.Join(root, "service-upgrade", tail.Directory)
	journalOK(t, os.MkdirAll(dir, 0700))
	for name, raw := range tail.Records {
		journalOK(t, exclusive(filepath.Join(dir, name), []byte(raw), 0600))
	}

	stagePath := filepath.Join(root, terminalStageName)
	journalOK(t, os.Mkdir(stagePath, 0700))
	stageDir, err := os.Open(stagePath)
	journalOK(t, err)
	t.Cleanup(func() { stageDir.Close() })
	stage, err := pinTerminalStage(data, stageDir)
	journalOK(t, err)
	held, err := scanUpgradeRecords(data)
	journalOK(t, err)
	return &restoredSwap{intentAt: f.now, journal: held}, stage, dir
}
