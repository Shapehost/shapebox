package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type retainedDeleteFake struct {
	runtimeFake
	calls                    int
	original, hash, deletion string
}

func (f *retainedDeleteFake) DeleteRetainedStopped(_ context.Context, original, hash, deletion string) (hostruntime.DeleteReceipt, error) {
	f.calls++
	f.original = original
	f.hash = hash
	f.deletion = deletion
	return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: original, CommandSHA256: hash, DeleteOperationID: deletion, ProfileSHA256: strings.Repeat("a", 64), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}, nil
}
func TestRetainedDeleteChecksAuthorityBeforeManager(t *testing.T) {
	for _, reason := range []string{"valid", "start-grant", "wrong-delete", "wrong-command", "wrong-node", "expired", "malformed", "unknown-field", "historical-generation"} {
		t.Run(reason, func(t *testing.T) {
			observed := runtimeObservation()
			artifacts, _ := json.Marshal(observed.Generation.Artifacts)
			c := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: observed.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			deletion := strings.Repeat("d", 32)
			now := time.Now().UTC()
			if reason == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			hash := c.SHA256()
			if reason == "wrong-command" {
				hash = strings.Repeat("f", 64)
			}
			grant, e := signer.SignDelete(hash, c.NodeID, c.NodeGeneration, c.OperationID, deletion, now)
			if e != nil {
				t.Fatal(e)
			}
			if reason == "start-grant" {
				grant, e = signer.Sign(hash, c.NodeID, c.NodeGeneration, c.OperationID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			if reason == "wrong-delete" {
				deletion = strings.Repeat("e", 32)
			}
			if reason == "malformed" {
				deletion = "../foreign"
			}
			f := &retainedDeleteFake{}
			node := "node-a"
			if reason == "wrong-node" {
				node = "node-b"
			}
			h := runtimeHandler{historicalGeneration: c.NodeGeneration, manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("deletion must not inspect current artifacts")
				return hostruntime.GenerationObservation{}, nil
			}}
			if reason == "historical-generation" {
				h.historicalGeneration = strings.Repeat("f", 64)
			}
			body, _ := json.Marshal(RuntimeDeleteRequest{Command: c, Grant: grant, DeleteOperationID: deletion})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"extra\":true}")...)
			}
			req := httptest.NewRequest("POST", "/v1/linux-runtime/retained-delete", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if reason == "valid" {
				if w.Code != 200 || f.calls != 1 || f.original != c.OperationID || f.hash != c.SHA256() || f.deletion != deletion {
					t.Fatal(w.Code, w.Body.String(), f)
				}
			} else if w.Code == 200 || f.calls != 0 {
				t.Fatal("invalid authority reached manager", w.Code, w.Body.String(), f.calls)
			}
		})
	}
}

func (f *retainedDeleteFake) LookupRetainedStopped(context.Context, string, string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, hostruntime.ErrRecoveryRequired
}
