package machines

import (
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
)

// SEC-11: a collection handed to a node is bound to one project. Its target
// (whose project decides every deleted key) must be the collection's project,
// which is also the project its progress is checked against; a collection that
// names another project's target is invalid on both sides of the wire.
func TestPublicationCollectionBindsTargetToItsProject(t *testing.T) {
	source := snapshotexport.SourceSpec{ProjectID: "tenant-a", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64), Root: snapshotexport.DiskSpec{Bytes: 4, SHA256: strings.Repeat("3", 64)}, Data: snapshotexport.DiskSpec{Bytes: 4, SHA256: strings.Repeat("4", 64)}}
	id := strings.Repeat("a", 32)
	plan := snapshotpublication.CollectionPlan{Target: snapshotpublication.ManifestRef{ID: id, Version: 1, Source: source, ManifestSHA256: strings.Repeat("5", 64)}, Protectors: []snapshotpublication.ManifestRef{}}
	c := PublicationCollection{PublicationID: id, TombstoneOperationID: strings.Repeat("b", 32), ProjectID: "tenant-a", NodeID: "node-a", Backend: PublicationBackend{ID: "store", ConfigSHA256: strings.Repeat("6", 64), Scope: "local", Enabled: true}, Plan: plan, PlanSHA256: planDigest(plan)}
	if !c.Valid() {
		t.Fatal("fixture invalid")
	}
	foreign := c
	foreign.ProjectID = "tenant-b"
	if foreign.Valid() {
		t.Fatal("collection of project B accepted a project A target")
	}
	if (PublicationCollectionResult{PublicationID: id, TombstoneOperationID: c.TombstoneOperationID, PlanSHA256: c.PlanSHA256, Report: snapshotpublication.CollectionReport{PublicationID: id, ManifestSHA256: plan.Target.ManifestSHA256, ManifestDeleted: true, ManifestAbsenceChecked: true}}).ValidFor(foreign) {
		t.Fatal("result accepted for a cross-project collection")
	}
}
