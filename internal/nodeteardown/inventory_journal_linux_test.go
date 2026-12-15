package nodeteardown

import (
	"context"
	"os"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// journalEvidence reads only owners identified by deleted snapshots and
// their forks. It never uses the export to decide which identities to read.
// The caller holds DATA and supplies a pinned profile and independently
// selected qualification. The full comparison must still check installed
// trust, completeness, the locked graph and fresh authority.
func (pin *pairedRootPin) journalEvidence(ctx context.Context, profile hostruntime.Profile, node string, qualification inventoryQualification, receipt string) ([]inventoryOwnerEvidence, error) {
	if pin == nil || len(pin.children) == 0 || len(pin.descriptor.Components) == 0 || !checkpointLive(ctx) || !qualification.valid() || !hexDigest.MatchString(receipt) {
		return nil, errInventoryPreview
	}
	ws := pin.descriptor.Components[len(pin.descriptor.Components)-1]
	if ws.Path != profile.Workspace {
		return nil, errInventoryPreview
	}
	fd, err := unix.FcntlInt(uintptr(pin.children[len(pin.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, errInventoryPreview
	}
	workspace := os.NewFile(uintptr(fd), ws.Path)
	defer workspace.Close()
	generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, profile, node, qualification.ExecutionPublicKey, qualification.QualificationChallengeID, receipt)
	if err != nil {
		return nil, errInventoryPreview
	}
	owners, err := hostruntime.VerifyDeletedSnapshotOwnersAt(ctx, workspace)
	if err != nil || len(owners) == 0 || len(owners) > 1024 {
		return nil, errInventoryPreview
	}
	ids := make([]string, len(owners))
	for i, o := range owners {
		ids[i] = o.OwnerOperationID
	}
	terminals, err := hostruntime.ObserveTeardownTerminalsAt(ctx, workspace, ids)
	if err != nil || len(terminals) != len(owners) {
		return nil, errInventoryPreview
	}
	result := make([]inventoryOwnerEvidence, len(owners))
	for i, r := range terminals {
		if r.OwnerOperationID != ids[i] {
			return nil, errInventoryPreview
		}
		result[i] = inventoryOwnerEvidence{Owner: owners[i], HeadOperationID: r.HeadOperationID, GenerationSHA256: generation, StopSHA256: r.StopSHA256, DeleteSHA256: r.DeleteSHA256}
	}
	if !pairedTerminalsMatch(node, generation, result, terminals) || !checkpointLive(ctx) {
		return nil, errInventoryPreview
	}
	return result, nil
}
