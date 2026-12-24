package serviceinstall

import "os"

// Cooperating service operations lock DATA, system units, then forwarding
// configuration. The caller retains all three pins and the original DATA
// lock. These locks cannot exclude independent systemd or freezer writers.
type upgradeServiceRoots struct {
	data            *os.File
	stamp           upgradeJournalStamp
	units, config   rollbackDirectoryLock
	lost, published bool
}

func lockUpgradeServiceRoots(data, units, config *os.File, unitDir, configDir string) (*upgradeServiceRoots, error) {
	if data == nil {
		return nil, ErrRecoveryRequired
	}
	stamp, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	u, err := lockRollbackDirectory(units, unitDir, true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	c, err := lockRollbackConfig(config, configDir)
	if err != nil {
		u.held.Close()
		return nil, ErrRecoveryRequired
	}
	roots := &upgradeServiceRoots{data: data, stamp: stamp, units: u, config: c}
	if !roots.intact() {
		roots.close()
		return nil, ErrRecoveryRequired
	}
	return roots, nil
}

// Once any observation loses ownership, later reacquisition cannot
// restore this attempt, including during cleanup.
func (r *upgradeServiceRoots) intact() bool {
	return r.check(false)
}

// Creating DATA/service-upgrade can change DATA's ctime and size once.
// The caller checks the authenticated journal prefix immediately afterward.
func (r *upgradeServiceRoots) afterPublish(first bool) bool {
	if r.published {
		r.lost = true
		return false
	}
	r.published = true
	return r.check(first)
}

func (r *upgradeServiceRoots) check(creatingJournal bool) bool {
	if r.lost || !r.units.intact() || !r.config.intact() {
		r.lost = true
		return false
	}
	current, err := lockedUpgradeDataStamp(r.data)
	if err != nil || current.Dev != r.stamp.Dev || current.Ino != r.stamp.Ino || (!creatingJournal && current != r.stamp) {
		r.lost = true
		return false
	}
	r.stamp = current
	return true
}

func (r *upgradeServiceRoots) close() {
	r.config.held.Close()
	r.units.held.Close()
}
