package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func prelaunchFixture() (CheckpointResumeRefusalProbe, CheckpointResumeRefusalResult, CheckpointAbortCommand, CheckpointAbortResult) {
	_, m, c := checkpointCommandFixture()
	c.MachineCommandSHA256 = strings.Repeat("9", 64)
	q := CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: c, IssuedAt: c.IssuedAt.Add(time.Second), ExpiresAt: c.IssuedAt.Add(30 * time.Second)}
	current := c.CurrentCompatibility
	current.CPUFingerprintSHA256 = strings.Repeat("7", 64)
	r := CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: current, SourceExit: checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("6", 64), ExitedAt: m.CreatedAt.Add(time.Second)}, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: CheckpointResumeRefusalClassification}
	a := CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("5", 32), Resume: c, Refusal: r, IssuedAt: q.ExpiresAt.Add(time.Minute)}
	result := CheckpointAbortResult{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: r.SourceExit, OwnershipRevision: 1, CompletedAt: a.IssuedAt.Add(time.Second)}
	return q, r, a, result
}
func TestCheckpointPrelaunchAuthorityAndHistoricalRefusal(t *testing.T) {
	q, r, a, result := prelaunchFixture()
	if !q.ValidAt(q.IssuedAt) || q.ValidAt(q.ExpiresAt) || !r.ValidFor(q) || !a.Valid() || !result.ValidFor(a) {
		t.Fatal("invalid fixture")
	}
	if q.ValidAt(a.IssuedAt) {
		t.Fatal("historical diagnosis should be expired")
	}
	if a.SHA256() == a.FenceSHA256() {
		t.Fatal("missing fence domain separation")
	}
	for name, change := range map[string]func(*CheckpointResumeRefusalResult){
		"same compatibility": func(r *CheckpointResumeRefusalResult) { r.CurrentCompatibility = q.Resume.CurrentCompatibility },
		"other boot": func(r *CheckpointResumeRefusalResult) {
			r.CurrentCompatibility.HostBootID = "11234567-89ab-cdef-0123-456789abcdee"
		},
		"other host":           func(r *CheckpointResumeRefusalResult) { r.CurrentCompatibility.HostID = "other" },
		"claimed revision":     func(r *CheckpointResumeRefusalResult) { r.OwnershipRevision = 2 },
		"other source":         func(r *CheckpointResumeRefusalResult) { r.SourceExit.Runtime.OperationID = strings.Repeat("4", 32) },
		"late":                 func(r *CheckpointResumeRefusalResult) { r.ObservedAt = q.ExpiresAt },
		"wrong classification": func(r *CheckpointResumeRefusalResult) { r.Classification = "stopped" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.ValidFor(q) {
				t.Fatal("unsafe refusal accepted")
			}
		})
	}
	changed := a
	changed.Resume.Identity.OperationID = strings.Repeat("3", 32)
	if changed.Valid() {
		t.Fatal("foreign abort attempt")
	}
	changed = a
	changed.OperationID = a.Resume.Identity.OperationID
	if changed.Valid() {
		t.Fatal("abort reuses resume operation")
	}
	bad := result
	bad.FenceSHA256 = a.SHA256()
	if bad.ValidFor(a) {
		t.Fatal("wrong fence domain")
	}
	bad = result
	bad.SourceExit.ReceiptSHA256 = strings.Repeat("3", 64)
	if bad.ValidFor(a) {
		t.Fatal("substituted exit")
	}
	bad = result
	bad.CompletedAt = a.IssuedAt.Add(-time.Second)
	if bad.ValidFor(a) {
		t.Fatal("completion before authority")
	}
	oversized := q
	oversized.Resume.Manifest.Compatibility.HostKernel = strings.Repeat("x", CheckpointPrelaunchMaxBytes)
	if oversized.Valid() || oversized.SHA256() != "" {
		t.Fatal("oversized probe")
	}
}
func TestCheckpointAbortCleanupKeepsPhysicalSourceIdentity(t *testing.T) {
	_, _, a, r := prelaunchFixture()
	s := a.Resume.Manifest.Source
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("2", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: s.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Checkpoints: []CheckpointPin{{a.Resume.Manifest.CheckpointID, a.Resume.ManifestSHA256}}, Abort: &r}
	if !c.Valid() {
		t.Fatal("valid cleanup refused")
	}
	legacy := c
	legacy.Abort = nil
	raw, _ := json.Marshal(legacy)
	if strings.Contains(string(raw), "abort") || !legacy.Valid() {
		t.Fatal("legacy wire changed")
	}
	if legacy.SHA256() == c.SHA256() {
		t.Fatal("abort receipt not bound")
	}
	for name, change := range map[string]func(*CheckpointCleanupCommand){
		"invented runtime": func(c *CheckpointCleanupCommand) {
			c.StartOperationID = a.Resume.Identity.OperationID
			c.StartCommandSHA256 = a.Resume.SHA256()
		},
		"wrong owner":   func(c *CheckpointCleanupCommand) { c.DiskOwnerOperationID = strings.Repeat("1", 32) },
		"wrong profile": func(c *CheckpointCleanupCommand) { c.ProfileSHA256 = strings.Repeat("1", 64) },
		"wrong node":    func(c *CheckpointCleanupCommand) { c.NodeID = "other" },
		"wrong pin": func(c *CheckpointCleanupCommand) {
			c.Checkpoints = []CheckpointPin{{a.Resume.Manifest.CheckpointID, strings.Repeat("1", 64)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			change(&bad)
			if bad.Valid() {
				t.Fatal("unsafe cleanup accepted")
			}
		})
	}
}
