package hostruntime

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestAcceptedGenerationDigest(t *testing.T) {
	_, ev := transitionFixture()
	e := ev.Source
	profile := Profile{Workspace: "/fleet"}
	e.Root.ProfileSHA256 = profileHash(profile)
	e.Qualification.ProfileSHA256 = profileHash(qualificationLaneProfile(profile))
	r := qualificationReceiptFixture()
	r.HostGeneration = &e.Qualification
	r.GenerationSHA256, r.ProfileSHA256 = e.Qualification.hash(), e.Qualification.ProfileSHA256
	p := QualificationProvenance{Version: 1, Root: e.Root, Lane: e.Qualification, RootCompatibility: e.Compatibility, LaneCompatibility: e.Compatibility, Receipt: r, ReceiptSHA256: snapshotHash(r), StartedAt: r.StartedAt, CompletedAt: r.CompletedAt}
	c := QualificationProvenanceAcceptance{Version: 1, NodeID: "node", ChallengeID: r.OperationID, Epoch: 1, GenerationSHA256: r.GenerationSHA256, ReceiptSHA256: p.ReceiptSHA256, ProvenanceSHA256: p.SHA256(), AcceptedAt: r.CompletedAt, ValidUntil: r.CompletedAt.Add(time.Minute)}
	newSigner := func() *executiongrant.Signer {
		key, err := executiongrant.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		signer, err := executiongrant.NewSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	signer := newSigner()
	grant, err := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, c.AcceptedAt, c.AcceptedAt.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := AcceptedQualificationProvenance{Version: 1, Acceptance: c, Grant: grant}
	command, _ := json.Marshal(intent{OperationID: r.OperationID, GenerationSHA256: r.GenerationSHA256, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt})
	receipt, _ := json.Marshal(r)
	node, key, id, digest := c.NodeID, signer.PublicKey(), r.OperationID, p.ReceiptSHA256
	verify := func() (string, error) {
		return acceptedGenerationDigest(profile, node, key, id, digest, p, a, command, receipt)
	}
	if got, err := verify(); err != nil || got != r.GenerationSHA256 || got == p.Root.hash() {
		t.Fatal(got, err)
	}
	for name, change := range map[string]func(){
		"digest":    func() { digest = snapshotHash("other") },
		"key":       func() { key = newSigner().PublicKey() },
		"node":      func() { node = "another" },
		"challenge": func() { id = strings.Repeat("a", 32) },
		"profile":   func() { profile.Workspace = "/other" },
		"capture":   func() { p.StartedAt = p.StartedAt.Add(-time.Second) },
		"epoch":     func() { a.Acceptance.Epoch++ },
		"signature": func() { a.Grant.Signature = "" },
		"receipt":   func() { receipt = append(receipt, ' ') },
		"intent":    func() { command = nil },
	} {
		t.Run(name, func(t *testing.T) {
			oldProfile, oldP, oldA, oldCmd, oldReceipt := profile, p, a, command, receipt
			change()
			got, err := verify()
			profile, p, a, command, receipt = oldProfile, oldP, oldA, oldCmd, oldReceipt
			node, key, id, digest = c.NodeID, signer.PublicKey(), r.OperationID, p.ReceiptSHA256
			if got != "" || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal(got, err)
			}
		})
	}
}
