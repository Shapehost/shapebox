package guestfilestream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func warmContractFixture(retirements int) WarmCleanup {
	c := contractCommand()
	target := c.Runtime
	target.MachineGeneration += int64(retirements) + 1
	target.StartOperationID = strings.Repeat("a", 32)
	target.AssignmentID = strings.Repeat("b", 32)
	target.StartCommandSHA256 = strings.Repeat("c", 64)
	hop := WarmCleanupHop{Source: c.Runtime, Target: target, CheckpointID: strings.Repeat("d", 32), ManifestSHA256: strings.Repeat("e", 64)}
	previous := ""
	for i := 0; i < retirements; i++ {
		record := checkpoint.UnlaunchedResumeRetirement{Version: 1, Resume: checkpoint.ResumeIdentity{OperationID: fmt.Sprintf("%032x", 100+i), CommandSHA256: strings.Repeat("f", 64), MachineGeneration: c.MachineGeneration + int64(i) + 1, AssignmentID: fmt.Sprintf("%032x", 200+i), AssignmentEpoch: 1, NodeGenerationSHA256: c.NodeGenerationSHA256, PreviousRetirementSHA256: previous}, ManifestSHA256: hop.ManifestSHA256, ReceiptSHA256: strings.Repeat("a", 64), QuarantineSHA256: strings.Repeat("b", 64), RetainedDiskMiB: 128, RetiredAt: c.IssuedAt}
		hop.RetiredAttempts = append(hop.RetiredAttempts, record)
		previous = record.SHA256()
	}
	return WarmCleanup{Version: 1, Command: c, Target: target, Chain: []WarmCleanupHop{hop}}
}
func TestWarmCleanupLegacyBytesAndHash(t *testing.T) {
	w := warmContractFixture(0)
	type oldHop struct {
		Source         Runtime `json:"source"`
		Target         Runtime `json:"target"`
		CheckpointID   string  `json:"checkpoint_id"`
		ManifestSHA256 string  `json:"manifest_sha256"`
	}
	old := struct {
		Version int      `json:"version"`
		Command Command  `json:"command"`
		Target  Runtime  `json:"target"`
		Chain   []oldHop `json:"chain"`
	}{w.Version, w.Command, w.Target, []oldHop{{w.Chain[0].Source, w.Chain[0].Target, w.Chain[0].CheckpointID, w.Chain[0].ManifestSHA256}}}
	before, _ := json.Marshal(old)
	after, _ := json.Marshal(w)
	if !bytes.Equal(before, after) {
		t.Fatal("legacy bytes changed")
	}
	expected := sha256.Sum256(append([]byte("agents-cloud/file-stream-warm-cleanup/v1\x00"), before...))
	actual, e := w.SHA256()
	if e != nil || actual != hex.EncodeToString(expected[:]) {
		t.Fatal("legacy hash changed", e)
	}
}
func TestWarmCleanupBoundedContiguousRetirementProof(t *testing.T) {
	for _, count := range []int{1, 16} {
		w := warmContractFixture(count)
		if e := w.Validate(); e != nil {
			t.Fatal("valid bounded history", count, e)
		}
	}
	for _, kind := range []string{"overflow", "gap", "missing predecessor", "wrong manifest", "wrong node", "duplicate operation", "duplicate assignment", "target reused", "missing receipt", "missing quarantine", "negative storage", "zero time", "wrong epoch"} {
		t.Run(kind, func(t *testing.T) {
			w := warmContractFixture(2)
			r := &w.Chain[0].RetiredAttempts[1]
			switch kind {
			case "overflow":
				w = warmContractFixture(17)
			case "gap":
				r.Resume.MachineGeneration++
			case "missing predecessor":
				r.Resume.PreviousRetirementSHA256 = ""
			case "wrong manifest":
				r.ManifestSHA256 = strings.Repeat("f", 64)
			case "wrong node":
				r.Resume.NodeGenerationSHA256 = strings.Repeat("f", 64)
			case "duplicate operation":
				r.Resume.OperationID = w.Chain[0].RetiredAttempts[0].Resume.OperationID
			case "duplicate assignment":
				r.Resume.AssignmentID = w.Chain[0].RetiredAttempts[0].Resume.AssignmentID
			case "target reused":
				r.Resume.OperationID = w.Target.StartOperationID
			case "missing receipt":
				r.ReceiptSHA256 = ""
			case "missing quarantine":
				r.QuarantineSHA256 = ""
			case "negative storage":
				r.RetainedDiskMiB = -1
			case "zero time":
				r.RetiredAt = time.Time{}
			case "wrong epoch":
				r.Resume.AssignmentEpoch = 2
			}
			if w.Validate() == nil {
				t.Fatal("invalid chain accepted")
			}
		})
	}
}
