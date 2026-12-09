package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
)

func TestCheckpointIntegrityRefusalAuthority(t *testing.T) {
	q, r, a, _ := prelaunchFixture()
	m := q.Resume.Manifest
	observe := func(v checkpoint.Artifact, inode uint64) checkpoint.ArtifactObservation {
		return checkpoint.ArtifactObservation{ExpectedSHA256: v.SHA256, ObservedSHA256: v.SHA256, Bytes: v.Bytes, Device: 1, Inode: inode}
	}
	proof := checkpoint.DiskRecoveryEvidence{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), ProvenanceSHA256: strings.Repeat("a", 64), Memory: observe(m.Artifacts.Memory, 10), State: observe(m.Artifacts.State, 11)}
	proof.Memory.ObservedSHA256 = strings.Repeat("e", 64)
	if proof.Memory.ExpectedSHA256 == proof.Memory.ObservedSHA256 {
		proof.Memory.ObservedSHA256 = strings.Repeat("d", 64)
	}
	r.Integrity = &proof
	r.Classification = CheckpointIntegrityRefusalClassification
	r.CurrentCompatibility = q.Resume.CurrentCompatibility
	if !r.ValidFor(q) {
		t.Fatal("same compatibility typed corruption refused")
	}
	for name, change := range map[string]func(*CheckpointResumeRefusalResult){
		"missing":        func(v *CheckpointResumeRefusalResult) { v.Integrity = nil },
		"wrong manifest": func(v *CheckpointResumeRefusalResult) { v.Integrity.ManifestSHA256 = strings.Repeat("f", 64) },
		"no mismatch": func(v *CheckpointResumeRefusalResult) {
			v.Integrity.Memory.ObservedSHA256 = v.Integrity.Memory.ExpectedSHA256
		},
		"foreign host": func(v *CheckpointResumeRefusalResult) { v.CurrentCompatibility.HostID = "foreign" },
		"foreign boot": func(v *CheckpointResumeRefusalResult) {
			v.CurrentCompatibility.HostBootID = "11234567-89ab-cdef-0123-456789abcdee"
		},
		"foreign arch": func(v *CheckpointResumeRefusalResult) {
			if v.CurrentCompatibility.Architecture == "amd64" {
				v.CurrentCompatibility.Architecture = "arm64"
			} else {
				v.CurrentCompatibility.Architecture = "amd64"
			}
		},
		"claimed":      func(v *CheckpointResumeRefusalResult) { v.OwnershipRevision = 2 },
		"expired":      func(v *CheckpointResumeRefusalResult) { v.ObservedAt = q.ExpiresAt },
		"legacy class": func(v *CheckpointResumeRefusalResult) { v.Classification = CheckpointResumeRefusalClassification },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			copy := proof
			bad.Integrity = &copy
			change(&bad)
			if bad.ValidFor(q) {
				t.Fatal("invalid authority accepted")
			}
		})
	}
	a.Refusal = r
	if !a.Valid() {
		t.Fatal("historical integrity diagnosis rejected")
	}
	raw, _ := json.Marshal(a)
	var decoded CheckpointAbortCommand
	if e := json.Unmarshal(raw, &decoded); e != nil || !decoded.Valid() || decoded.SHA256() != a.SHA256() {
		t.Fatal("roundtrip authority", e)
	}
	decoded.Refusal.Integrity.ProvenanceSHA256 = strings.Repeat("b", 64)
	if decoded.SHA256() == a.SHA256() {
		t.Fatal("substituted evidence hash unchanged")
	}
	_, legacy, _, _ := prelaunchFixture()
	raw, _ = json.Marshal(legacy)
	if strings.Contains(string(raw), "integrity") {
		t.Fatal("legacy wire changed")
	}
}
