package hostruntime

import (
	"strings"
	"testing"
)

func TestWarmResumeRoutePreservesOwnerAndClearsImportBinding(t *testing.T) {
	_, _, resume := checkpointCommandFixture()
	source := fleetEntry{Version: 1, Owner: resume.Manifest.Source.DiskOwnerOperationID, OperationID: resume.Manifest.Source.StartOperationID, CommandSHA256: resume.Manifest.Source.StartCommandSHA256, ProfileSHA256: strings.Repeat("a", 64), RuntimeUID: 200000, RuntimeGID: 200000, NetworkMode: "isolated_no_nic", RestoreManifestSHA256: strings.Repeat("b", 64)}
	warm := warmResumeRoute(source, resume)
	if warm.OperationID != resume.Identity.OperationID || warm.CommandSHA256 != resume.SHA256() || warm.RestoreManifestSHA256 != "" || source.RestoreManifestSHA256 == "" {
		t.Fatal("warm alias identity/import separation")
	}
	restored := warm
	restored.OperationID = source.OperationID
	restored.CommandSHA256 = source.CommandSHA256
	restored.RestoreManifestSHA256 = source.RestoreManifestSHA256
	if !sameFleetEntry(restored, source) {
		t.Fatal("warm alias changed source owner/profile/shape")
	}
}
