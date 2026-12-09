package filestreamrelay

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

func TestWarmCleanupBindingAndSeparateControlBounds(t *testing.T) {
	now := time.Now().UTC()
	runtime := fs.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("7", 32)}
	c := fs.Command{Version: 2, TransferID: strings.Repeat("8", 32), Runtime: runtime, Action: fs.ActionGet, Name: "old.bin", MaxBytes: 1024, IssuedAt: now.Add(-11 * time.Minute), ExpiresAt: now.Add(-time.Minute)}
	w := fs.WarmCleanup{Version: 1, Command: c}
	for i := 0; i < fs.MaxWarmCleanupHops; i++ {
		next := runtime
		next.MachineGeneration++
		next.AssignmentID = fmt.Sprintf("%032x", 100+i)
		next.StartOperationID = fmt.Sprintf("%032x", 200+i)
		next.StartCommandSHA256 = fmt.Sprintf("%064x", 300+i)
		w.Chain = append(w.Chain, fs.WarmCleanupHop{Source: runtime, Target: next, CheckpointID: fmt.Sprintf("%032x", 400+i), ManifestSHA256: strings.Repeat("a", 64)})
		runtime = next
	}
	w.Target = runtime
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := signer.SignFileStreamWarm(executiongrant.FileStreamWarmReleaseScope, w, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	q := Request{ID: strings.Repeat("9", 32), Sequence: 1, WarmCleanup: &WarmOperation{Action: "release", Cleanup: w}, Grant: grant}
	node, hash, err := q.Binding()
	if err != nil || node != runtime.NodeID || hash != grant.Payload.CommandSHA256 {
		t.Fatal("binding", err)
	}
	raw, _ := json.Marshal(q)
	if len(raw) <= MaxControl || len(raw) > controlLimit(q) {
		t.Fatal("max chain control bounds", len(raw))
	}
	if controlLimit(Response{}) != MaxControl || controlLimit(Request{}) != MaxControl {
		t.Fatal("ordinary limits expanded")
	}
	q.WarmCleanup.Action = "read"
	if _, _, err = q.Binding(); err == nil {
		t.Fatal("warm data operation accepted")
	}
	q.WarmCleanup.Action = "release"
	q.Operation = &Operation{Action: "release", Command: c}
	if _, _, err = q.Binding(); err == nil {
		t.Fatal("mixed historical authorities accepted")
	}
	q.Operation = nil
	q.WarmCleanup.Cleanup.Chain[0].Source.StartOperationID = strings.Repeat("f", 32)
	if _, _, err = q.Binding(); err == nil {
		t.Fatal("broken chain accepted")
	}
}
