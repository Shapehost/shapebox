package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

const (
	assignmentIssuerAnchorDomain = "shapebox/teardown-assignment-issuer-anchor/v1\x00"
	maxAssignmentAnchorSize      = 16384
)

// The issuer checks this scope before it has encoded the signed inventory
// record. Reopening also requires the independent digest of the entire anchor.
func (a assignmentIssuerAnchor) validScope() bool {
	p, r := a.Pins, a.Expected
	s := p.Scope
	if !p.valid() || len(s.Schema) > maxAssignmentAnchorSize || !utf8.ValidString(s.Schema) || strings.ContainsRune(s.Schema, 0) ||
		a.PlanSHA256 == [32]byte{} || a.Witness == [32]byte{} || a.ResponseKey == [32]byte{} || a.Witness == a.ResponseKey ||
		r.Actor != s.Actor || r.SecondAdmin != p.SecondAdmin || r.NodeID != s.NodeID ||
		r.InstallPlanSHA256 != s.InstallPlanSHA256 || r.GenerationSHA256 != s.GenerationSHA256 ||
		r.Challenge != s.Challenge || r.QualificationChallengeID != s.QualificationChallengeID ||
		r.Snapshot != s.Snapshot || r.InventoryKey != s.Key || r.Successor.Anchor.Seq != p.Tip.Seq+1 {
		return false
	}
	for _, key := range [][32]byte{s.Key, p.Keys[0], p.Keys[1]} {
		if key == a.Witness || key == a.ResponseKey {
			return false
		}
	}
	// Reuse the response protocol's checkpoint and window validation.
	// No message is sent or signed and no freshness is inferred.
	_, err := r.Message(a.PlanSHA256)
	return err == nil
}

func (a assignmentIssuerAnchor) encode() ([]byte, [32]byte, error) {
	if a.RecordSHA256 == [32]byte{} || a.RecordSHA256 == a.PlanSHA256 || !a.validScope() {
		return nil, [32]byte{}, ErrConflict
	}
	body, err := json.Marshal(a)
	if err != nil || len(body) > maxAssignmentAnchorSize-len(assignmentIssuerAnchorDomain) {
		return nil, [32]byte{}, ErrConflict
	}
	raw := append([]byte(assignmentIssuerAnchorDomain), body...)
	return raw, sha256.Sum256(raw), nil
}

func decodeAssignmentIssuerAnchor(raw []byte, pin [32]byte) (assignmentIssuerAnchor, error) {
	var a assignmentIssuerAnchor
	if len(raw) > maxAssignmentAnchorSize || pin == [32]byte{} || !bytes.HasPrefix(raw, []byte(assignmentIssuerAnchorDomain)) ||
		sha256.Sum256(raw) != pin || json.Unmarshal(raw[len(assignmentIssuerAnchorDomain):], &a) != nil {
		return assignmentIssuerAnchor{}, ErrConflict
	}
	// Re-encoding rejects duplicate or unknown fields and lossy array decodes.
	canonical, _, err := a.encode()
	if err != nil || !bytes.Equal(raw, canonical) {
		return assignmentIssuerAnchor{}, ErrConflict
	}
	return a, nil
}
