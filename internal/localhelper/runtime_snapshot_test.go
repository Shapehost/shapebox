package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type snapshotRuntimeFake struct {
	runtimeFake
	calls  int
	result hostruntime.SnapshotResult
}

func (f *snapshotRuntimeFake) Snapshot(_ context.Context, _ hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, error) {
	f.calls++
	return f.result, nil
}

func (f *snapshotRuntimeFake) LookupSnapshot(_ context.Context, _ hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
	return f.result, true, nil
}

func TestSnapshotLookupNeedsExactReceiptButNoFreshQualification(t *testing.T) {
	g := runtimeObservation()
	c := snapshotFixtureCommand(g)
	m := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
	backend := &snapshotRuntimeFake{result: hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}}
	h := &runtimeHandler{manager: backend, trust: RuntimeTrust{NodeID: c.SourceNodeID}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Error("historical lookup required fresh qualification")
		return hostruntime.GenerationObservation{}, nil
	}}
	for _, foreign := range []bool{false, true} {
		q := c
		if foreign {
			q.SourceNodeID = "foreign"
		}
		raw, _ := json.Marshal(q)
		r := httptest.NewRequest("POST", "/v1/linux-runtime/snapshot-lookup", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !foreign && w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if foreign && w.Code != 403 {
			t.Fatal("foreign lookup", w.Code)
		}
	}
	backend.result.OperationID = strings.Repeat("e", 32)
	raw, _ := json.Marshal(c)
	r := httptest.NewRequest("POST", "/v1/linux-runtime/snapshot-lookup", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertInvalidSnapshotReceiptStopsQueue(t, w.Code)
	if backend.calls != 0 {
		t.Fatal("lookup invoked mutation")
	}
}
func snapshotFixtureCommand(g hostruntime.GenerationObservation) hostruntime.SnapshotCommand {
	return hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: strings.Repeat("1", 32), SnapshotID: strings.Repeat("2", 32), ProjectID: "project", SourceMachineID: strings.Repeat("3", 32), SourceGeneration: 1, SourceAssignmentID: strings.Repeat("4", 32), SourceAssignmentEpoch: 1, SourceStartOperationID: strings.Repeat("5", 32), SourceStartCommandSHA256: strings.Repeat("6", 64), DiskOwnerOperationID: strings.Repeat("5", 32), SourceNodeID: "node-a", SourceNodeGenerationSHA256: g.SHA256, StopOperationID: strings.Repeat("7", 32), ShutdownEvidenceSHA256: strings.Repeat("8", 64), QualifiedProfileSHA256: g.Generation.ProfileSHA256, ArtifactPolicyID: "policy", KernelSHA256: g.Generation.Artifacts.Kernel, RootFSSHA256: g.Generation.Artifacts.RootFS, DataDiskSHA256: g.Generation.Artifacts.DataDisk, IssuedAt: time.Now().UTC()}
}
func TestSnapshotHelperChecksDedicatedAuthorityBeforeMutation(t *testing.T) {
	for _, reason := range []string{"valid", "start-grant", "wrong-action", "wrong-hash", "wrong-node", "expired", "changed-generation", "wrong-result", "delete-after-drift"} {
		t.Run(reason, func(t *testing.T) {
			g := runtimeObservation()
			c := snapshotFixtureCommand(g)
			m := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("b", 64)}, CreatedAt: time.Now().UTC()}
			scope := executiongrant.SnapshotCreateScope
			state := "ready"
			if reason == "delete-after-drift" {
				c.Action = "delete"
				c.OperationID = strings.Repeat("9", 32)
				c.SnapshotManifestSHA256 = m.SHA256()
				scope = executiongrant.SnapshotDeleteScope
				state = "deleted"
			}
			if !c.Valid() || !m.Valid() {
				t.Fatal("invalid fixture")
			}
			result := hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: state, Manifest: &m, ManifestSHA256: m.SHA256()}
			raw, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(raw)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if reason == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			grant, err := signer.SignSnapshot(scope, c.SHA256(), c.SourceNodeID, c.SourceNodeGenerationSHA256, c.OperationID, now)
			if err != nil {
				t.Fatal(err)
			}
			if reason == "start-grant" {
				grant, err = signer.Sign(c.SHA256(), c.SourceNodeID, c.SourceNodeGenerationSHA256, c.OperationID, now)
			}
			if reason == "wrong-action" {
				grant, err = signer.SignSnapshot(executiongrant.SnapshotDeleteScope, c.SHA256(), c.SourceNodeID, c.SourceNodeGenerationSHA256, c.OperationID, now)
			}
			if err != nil {
				t.Fatal(err)
			}
			if reason == "wrong-hash" {
				c.ShutdownEvidenceSHA256 = strings.Repeat("d", 64)
			}
			if reason == "wrong-node" {
				c.SourceNodeID = "other-node"
			}
			if reason == "wrong-result" {
				result.OperationID = strings.Repeat("e", 32)
			}
			backend := &snapshotRuntimeFake{result: result}
			h := &runtimeHandler{manager: backend, trust: RuntimeTrust{NodeID: "node-a", PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				if reason == "changed-generation" || reason == "delete-after-drift" {
					return hostruntime.GenerationObservation{}, nil
				}
				return g, nil
			}}
			body, _ := json.Marshal(RuntimeSnapshotRequest{Command: c, Grant: grant})
			request := httptest.NewRequest("POST", "/v1/linux-runtime/snapshot", bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request)
			valid := reason == "valid" || reason == "delete-after-drift"
			if valid && w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			if !valid && w.Code == 200 {
				t.Fatal("invalid authority/result accepted")
			}
			if reason == "wrong-result" {
				assertInvalidSnapshotReceiptStopsQueue(t, w.Code)
			}
			wantCalls := 0
			if valid || reason == "wrong-result" {
				wantCalls = 1
			}
			if backend.calls != wantCalls {
				t.Fatal("mutation before authority", backend.calls, wantCalls)
			}
		})
	}
}

func assertInvalidSnapshotReceiptStopsQueue(t *testing.T, status int) {
	t.Helper()
	if status != http.StatusInternalServerError {
		t.Fatalf("invalid snapshot receipt returned HTTP %d", status)
	}
	err := snapshotRequestFailure(&HelperRejection{Status: status})
	if err == nil || errors.Is(err, hostruntime.ErrSnapshotUnavailable) {
		t.Fatal("invalid snapshot receipt must stop reconciliation")
	}
}
