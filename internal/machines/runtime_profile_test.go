package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"testing"
)

func TestRuntimeProfileLegacyJSONAndBinding(t *testing.T) {
	s := TemplateSpec{Name: "lab", Pool: "lab", ArtifactPolicyID: "policy", VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	raw, _ := json.Marshal(s)
	const legacy = `{"name":"lab","pool":"lab","artifact_policy_id":"policy","vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512}`
	expectedHash := sha256.Sum256([]byte(legacy))
	actualHash := sha256.Sum256(raw)
	if hex.EncodeToString(expectedHash[:]) != hex.EncodeToString(actualHash[:]) {
		t.Fatal("legacy hash changed")
	}
	if string(raw) != legacy || !s.ValidRuntimeProfile() {
		t.Fatalf("legacy JSON changed: %s", raw)
	}
	shape := runtimeprofile.Legacy()
	s.RuntimeProfile = &shape
	if s.ValidRuntimeProfile() {
		t.Fatal("missing digest accepted")
	}
	s.RuntimeProfileSHA256 = shape.SHA256()
	if !s.ValidRuntimeProfile() {
		t.Fatal("explicit legacy rejected")
	}
	s.MemoryMiB++
	if s.ValidRuntimeProfile() {
		t.Fatal("mismatched resources accepted")
	}
	s.RuntimeProfile = nil
	if s.ValidRuntimeProfile() {
		t.Fatal("digest without shape accepted")
	}
}

func TestRuntimeProfileObservationExactIdentity(t *testing.T) {
	shape := runtimeprofile.Legacy()
	tplt := TemplateSpec{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if runtimeProfileMatches(tplt, hostruntime.PersistentStatus{}) {
		t.Fatal("explicit profile accepted legacy status")
	}
	st := hostruntime.PersistentStatus{RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if !runtimeProfileMatches(tplt, st) {
		t.Fatal("matching identity rejected")
	}
	if runtimeProfileMatches(TemplateSpec{}, st) {
		t.Fatal("legacy accepted explicit identity")
	}
	other := shape
	other.PidsMax = 128
	st.RuntimeProfile = &other
	if runtimeProfileMatches(tplt, st) {
		t.Fatal("changed shape accepted")
	}
}
