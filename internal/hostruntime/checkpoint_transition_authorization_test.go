package hostruntime

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"testing"
	"time"
)

func TestTransitionExecutionAuthorizationExactHistoricalGrant(t *testing.T) {
	c := transitionExecutionFixture(t)
	e := transitionPreparedExecutionFixture(c)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	issued := e.Preparation.PreparedAt.Add(time.Second)
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, issued, issued.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	if !a.Valid(signer.PublicKey()) || !a.ValidAt(signer.PublicKey(), issued) || a.ValidAt(signer.PublicKey(), grant.Payload.ExpiresAt) || !a.Valid(signer.PublicKey()) {
		t.Fatal("historical vs fresh authority")
	}
	for _, kind := range []string{"signature", "session", "scope", "generation", "operation", "interval"} {
		t.Run(kind, func(t *testing.T) {
			b := a
			switch kind {
			case "signature":
				b.Grant.Signature = "invalid"
			case "session":
				b.Execution.Preparation.SessionID = strings.Repeat("e", 32)
			case "scope":
				b.Grant, _ = signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, issued, issued.Add(30*time.Second))
			case "generation":
				b.Grant, _ = signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Manifest.Source.NodeGenerationSHA256, c.Identity.OperationID, issued, issued.Add(30*time.Second))
			case "operation":
				b.Grant, _ = signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, strings.Repeat("e", 32), issued, issued.Add(30*time.Second))
			case "interval":
				b.Grant, _ = signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, e.Preparation.ExpiresAt, e.Preparation.ExpiresAt.Add(30*time.Second))
			}
			if b.Valid(signer.PublicKey()) {
				t.Fatal("substituted authority accepted")
			}
		})
	}
}
