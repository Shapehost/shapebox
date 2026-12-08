package transitiontest

import (
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// Publication export and restore-abort values for transport tests. Each is
// self-consistent (it passes the CP's validity check before the record
// lookup) and names only the publication or restore operation the caller
// passes; none is valid for a command the CP issued (SEC-63).

// ExportOperationID is the export operation of every Export command.
var ExportOperationID = strings.Repeat("e0", 16)

// Export is a valid version-1 export command of the given publication on
// node. Its snapshot, backend and source are synthetic.
func Export(publication, node string) hostruntime.ExportCommand {
	c := hostruntime.ExportCommand{Version: 1, PublicationID: publication, OperationID: ExportOperationID, ProjectID: "project", SnapshotID: strings.Repeat("e1", 16), SnapshotManifestSHA256: strings.Repeat("4", 64), NodeID: node, NodeGenerationSHA256: strings.Repeat("5", 64), QualifiedProfileSHA256: strings.Repeat("6", 64), BackendID: "local-store", BackendConfigSHA256: strings.Repeat("7", 64), BackendScope: "local", StagingMiB: 40, RemoteMiB: 1}
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: 4, SHA256: strings.Repeat("8", 64)}, Data: snapshotexport.DiskSpec{Bytes: 4, SHA256: strings.Repeat("9", 64)}}
	if !c.Valid() {
		panic("invalid export fixture")
	}
	return c
}

// ExportReleased is the helper's release receipt of c with the decision
// outcome ("verified" or "canceled").
func ExportReleased(c hostruntime.ExportCommand, outcome string) hostruntime.ExportStatus {
	d := hostruntime.ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: outcome}
	if outcome == "verified" {
		d.ManifestSHA256 = strings.Repeat("a", 64)
	}
	s := hostruntime.ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
	if !s.ValidFor(c) {
		panic("invalid export release fixture")
	}
	return s
}

// RestoreAbort is an abort of the publication restore operation/hash of
// machine, restoring snapshot (a valid snapshot manifest), and the node's
// removal receipt.
func RestoreAbort(snapshot hostruntime.SnapshotManifest, machine, operation, hash string, at time.Time) (hostruntime.PublicationImportAbort, hostruntime.PublicationImportAbortReceipt) {
	sc := snapshot.Command
	spec := hostruntime.PublicationRestoreSpec{
		Restore: hostruntime.SnapshotRestoreSpec{SnapshotID: sc.SnapshotID, ManifestSHA256: snapshot.SHA256(), ProjectID: sc.ProjectID, OperationID: operation, CommandSHA256: hash, NetworkMode: "isolated_no_nic", RuntimeProfile: sc.RuntimeProfile, Identity: guestbootstrap.RestoreIdentity{Version: guestbootstrap.Version, SnapshotID: sc.SnapshotID, MachineID: machine, OperationID: operation, Nonce: strings.Repeat("a", 64)}},
		Source:  hostruntime.PublicationRestoreSource{PublicationID: strings.Repeat("e3", 16), PublicationManifestSHA256: strings.Repeat("b", 64), BackendID: "local-store", BackendConfigSHA256: strings.Repeat("7", 64), BackendScope: "local", Snapshot: snapshot},
	}
	a := hostruntime.PublicationImportAbort{Spec: spec, AbortOperationID: strings.Repeat("e4", 16), RequestedAt: at.UTC()}
	r := hostruntime.PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: a.RequestedAt.Add(time.Second)}
	if !a.ValidFor(spec) || !r.ValidFor(a) {
		panic("invalid publication restore abort fixture")
	}
	return a, r
}
