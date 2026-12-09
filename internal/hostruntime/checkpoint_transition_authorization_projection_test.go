package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTransitionAuthorizationProjectionPreservesDebt(t *testing.T) {
	m, r, _ := transitionExecutionOnDiskFixture(t, true)
	e := transitionPreparedExecutionFixture(r.Command)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	issued := e.Preparation.PreparedAt
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), r.Command.Evidence.NodeID, r.Command.Identity.NodeGenerationSHA256, r.Command.Identity.OperationID, issued, issued.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	if !a.Valid(signer.PublicKey()) {
		t.Fatal("invalid authorization fixture")
	}
	before, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.p.Workspace, "persistent-checkpoints", r.Command.Identity.OperationID+".transition-execution.json")

	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = readCheckpointAccountingProjection(context.Background(), m.p); err == nil {
		t.Fatal("running transition missing execution authority accepted")
	}
	raw, _ := json.Marshal(a)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	after, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || after.active != before.active || after.diskMiB != before.diskMiB || len(after.transitionAuthorizations) != 1 {
		t.Fatal("authorization changed debt", err)
	}
	a.Grant.Payload.OperationID = "11111111111111111111111111111111"
	raw, _ = json.Marshal(a)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readCheckpointAccountingProjection(context.Background(), m.p); err == nil {
		t.Fatal("substituted authorization accepted")
	}
}
