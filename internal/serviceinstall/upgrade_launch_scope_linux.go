package serviceinstall

import (
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/installer"
)

// Compare the entire value against the independent owner's scope. Matching
// does not establish service exclusion or the source's rollback capability.
type upgradeLaunchScope struct {
	reviewed, boot, installation, node, generation string
	dataDir, observation                           string
	data                                           installer.DataIdentity
	units                                          [3]string
	forward, until                                 time.Time
}

func installedLaunchScope(reviewed, plan, observation string, forward time.Time) (upgradeLaunchScope, error) {
	var zero upgradeLaunchScope
	o := stageObserver{reviewed: reviewed}
	e := &o.evidence
	if len(reviewed) != 64 || len(observation) > 128<<10 || decode([]byte(observation), e) != nil {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(e)
	if err != nil || string(raw) != observation || !o.acceptsProposal(plan, e.NodeID, time.Now()) {
		return zero, ErrRecoveryRequired
	}
	// A candidate may have started before its durable stage was recorded.
	disposition, err := rollbackDisposition(upgradeHistoricalProof{upgradePlanEvidence: *e}, 7)
	data := e.Host.DataIdentity()
	if err != nil || disposition != upgradeInspectBackups || !fsidentity.ValidUUID(data.BootID) ||
		!fsidentity.ValidUUID(data.FilesystemUUID) || data.DataDevice == 0 || data.DataDevice != e.Installed.Snapshot.DataDevice ||
		e.Host.DataDir != e.Installed.Config.Installer.DataDir {
		return zero, ErrRecoveryRequired
	}
	forward = forward.UTC()
	until := forward.Add(upgradeCleanupGrace)
	if !time.Now().Before(forward) || !forward.Before(until) || until.Year() > 9999 {
		return zero, ErrRecoveryRequired
	}
	s := upgradeLaunchScope{
		reviewed: reviewed, boot: data.BootID, installation: e.Installed.Digest, node: e.NodeID,
		generation: e.Generation.SHA256(), dataDir: e.Host.DataDir, data: data,
		observation: hash(raw), forward: forward, until: until,
	}
	units := installationUnits(e.Installed)
	if copy(s.units[:], units) != len(units) {
		return zero, ErrRecoveryRequired
	}
	return s, nil
}
