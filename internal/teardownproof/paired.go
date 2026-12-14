package teardownproof

import (
	"regexp"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var (
	inventoryID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hexDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Index checks local snapshot and fork references against independently
// verified owner claims. The signer and node require the same projection.
// Matching actual journal bytes remains the locked reader's responsibility.
func (p Paired) Index(owners []hostruntime.RecoveryOwnerClaim) (map[string]Snapshot, map[string]hostruntime.RecoveryRestoreBinding, bool) {
	if p.Version != 1 || len(p.Snapshots) == 0 || len(p.Snapshots) > 1024 || len(p.Restores) > len(owners) {
		return nil, nil, false
	}
	machines := map[string]string{}
	operations := map[string]hostruntime.RecoveryOwnerClaim{}
	for _, o := range owners {
		machines[o.MachineID] = o.ProjectID
		operations[o.OwnerOperationID] = o
	}
	snapshots, restores := map[string]Snapshot{}, map[string]hostruntime.RecoveryRestoreBinding{}
	for _, s := range p.Snapshots {
		b := s.Binding
		_, duplicate := snapshots[b.SnapshotID]
		project, found := machines[b.SourceMachineID]
		if duplicate || !found || project != b.ProjectID || !inventoryID.MatchString(b.SnapshotID) ||
			b.State != hostruntime.RecoverySnapshotDeleted || b.DiskMiB <= 0 || b.DiskMiB > 1<<40 ||
			!hexDigest.MatchString(b.ManifestSHA256) || !hexDigest.MatchString(s.CaptureSHA256) || !hexDigest.MatchString(s.DeleteSHA256) || s.CaptureSHA256 == s.DeleteSHA256 {
			return nil, nil, false
		}
		snapshots[b.SnapshotID] = s
	}
	for _, r := range p.Restores {
		_, duplicate := restores[r.OperationID]
		o, found := operations[r.OperationID]
		s, exists := snapshots[r.SnapshotID]
		if duplicate || !found || !exists || o.ProjectID != s.Binding.ProjectID || o.MachineID == s.Binding.SourceMachineID ||
			r.ManifestSHA256 != s.Binding.ManifestSHA256 || !hexDigest.MatchString(r.CommandSHA256) || !hexDigest.MatchString(r.SpecSHA256) ||
			r.PublicationID != "" || r.ImportSpecSHA256 != "" {
			return nil, nil, false
		}
		restores[r.OperationID] = r
	}
	return snapshots, restores, true
}
