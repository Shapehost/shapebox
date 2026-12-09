package hostruntime

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"testing"
	"time"
)

func TestTransitionRepairAuthorityIsExplicitExactAndExpired(t *testing.T) {
	c, _ := transitionTerminalFixture(t, "never_launched")
	e := transitionPreparedExecutionFixture(c.Resume)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	at := e.Preparation.PreparedAt
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Resume.Evidence.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.Resume.Identity.OperationID, at, at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	c.RepairAuthorization = &a
	c.IssuedAt = grant.Payload.ExpiresAt
	if !c.Valid() || !a.Valid(signer.PublicKey()) {
		t.Fatal("explicit repair contract invalid")
	}
	original := c.SHA256()
	c.NoDelivery = true
	if !c.Valid() || c.SHA256() == original {
		t.Fatal("no-delivery not explicitly bound")
	}
	without := c
	without.RepairAuthorization = nil
	if without.Valid() {
		t.Fatal("no-delivery without original authority")
	}
	raw, _ := json.Marshal(c)
	t.Log("bounded repair command bytes", len(raw))
	for _, kind := range []string{"live", "running", "revision", "scope", "command", "signature", "generation"} {
		t.Run(kind, func(t *testing.T) {
			changed := c
			auth := a
			changed.RepairAuthorization = &auth
			switch kind {
			case "live":
				changed.IssuedAt = grant.Payload.ExpiresAt.Add(-time.Nanosecond)
			case "running":
				changed.Kind = "dead_exit"
			case "revision":
				changed.ExpectedOwnership.Revision++
			case "scope":
				auth.Grant.Payload.Scope = executiongrant.QualificationProvenanceAcceptScope
			case "command":
				auth.Execution.Request.Command.IssuedAt = auth.Execution.Request.Command.IssuedAt.Add(time.Nanosecond)
			case "signature":
				auth.Grant.Signature = ""
			case "generation":
				auth.Grant.Payload.NodeGenerationSHA256 = c.Resume.Manifest.Source.NodeGenerationSHA256
			}
			if changed.Valid() {
				t.Fatal("changed repair accepted", kind)
			}
		})
	}
}
