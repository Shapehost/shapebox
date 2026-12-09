package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func helperCollectRuntime(op, hash, boot string) checkpoint.RuntimeIdentity {
	return checkpoint.RuntimeIdentity{OperationID: op, CommandSHA256: hash, HostBootID: boot, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}
}
func helperCollectFixture() (hostruntime.CheckpointCollectCommand, hostruntime.CheckpointCollectResult) {
	s, m, rc := helperRecoveryCommands()
	rc.ProfileSHA256 = s.Source.ProfileSHA256
	target := hostruntime.SuspendResult{Version: 1, Command: s, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: helperCollectRuntime(s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("1", 64), ExitedAt: m.CreatedAt.Add(time.Second)}, CompletedAt: rc.IssuedAt}
	status := helperRecoveryProbe().Resume.Status
	status.RuntimeProfile = &m.Resources
	status.RuntimeProfileSHA256 = m.Resources.SHA256()
	status.OperationID = rc.Identity.OperationID
	status.CommandSHA256 = rc.SHA256()
	status.ProfileSHA256 = rc.ProfileSHA256
	status.StartedAt = rc.IssuedAt.Add(time.Second)
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: status, Runtime: helperCollectRuntime(rc.Identity.OperationID, rc.SHA256(), rc.CurrentCompatibility.HostBootID), CompletedAt: status.StartedAt.Add(time.Second)}
	next := s
	next.CheckpointID = strings.Repeat("2", 32)
	next.Source.StartOperationID = rc.Identity.OperationID
	next.Source.StartCommandSHA256 = rc.SHA256()
	next.Source.Generation = rc.Identity.MachineGeneration
	next.Source.AssignmentID = rc.Identity.AssignmentID
	next.Source.AssignmentEpoch = rc.Identity.AssignmentEpoch
	next.Source.SuspendOperationID = strings.Repeat("3", 32)
	next.IssuedAt = resumed.CompletedAt.Add(time.Second)
	nm := m
	nm.CheckpointID = next.CheckpointID
	nm.Source = next.ManifestSource()
	nm.CreatedAt = next.IssuedAt.Add(time.Second)
	successor := hostruntime.SuspendResult{Version: 1, Command: next, Manifest: nm, SourceExit: checkpoint.ExitProof{Runtime: resumed.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: nm.CreatedAt.Add(time.Second)}, CompletedAt: nm.CreatedAt.Add(2 * time.Second)}
	c := hostruntime.CheckpointCollectCommand{Version: 1, OperationID: strings.Repeat("5", 32), NodeGenerationSHA256: s.Source.NodeGenerationSHA256, MachineID: s.Source.MachineID, NodeID: s.Source.NodeID, DiskOwnerOperationID: s.Source.DiskOwnerOperationID, ProfileSHA256: s.Source.ProfileSHA256, Target: target, Resume: resumed, Successor: successor}
	identity := rc.ResumeIdentity()
	runtime := resumed.Runtime
	source := target.SourceExit
	exit := successor.SourceExit
	collection := checkpoint.CollectionReceipt{Version: 1, Manifest: m, Ownership: checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 5, Phase: "retired", SourceExit: &source, Resume: &identity, Runtime: &runtime, ResumeExit: &exit}, CollectedAt: successor.CompletedAt.Add(time.Second)}
	return c, hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: collection, CompletedAt: collection.CollectedAt.Add(time.Second), ArtifactsRemoved: true, BackingRemoved: true}
}

type checkpointCollectFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (f *checkpointCollectFake) CollectCheckpoint(_ context.Context, c hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, error) {
	f.calls++
	_, r := helperCollectFixture()
	r.Command = c
	if f.bad {
		r.BackingRemoved = false
	}
	return r, nil
}
func (f *checkpointCollectFake) LookupCheckpointCollect(_ context.Context, c hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, bool, error) {
	f.calls++
	return hostruntime.CheckpointCollectResult{}, false, nil
}
func TestCheckpointCollectHelperDedicatedAuthority(t *testing.T) {
	for _, scenario := range []string{"valid", "scope", "expired", "changed_command", "foreign_node", "unknown", "query", "lookup", "invalid_result"} {
		t.Run(scenario, func(t *testing.T) {
			c, r := helperCollectFixture()
			if !c.Valid() || !r.ValidFor(c) {
				t.Fatal("fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			scope := executiongrant.CheckpointCollectScope
			now := time.Now().UTC()
			if scenario == "scope" {
				scope = executiongrant.CheckpointCleanupScope
			}
			if scenario == "expired" {
				now = now.Add(-time.Minute)
			}
			grant, e := signer.SignCheckpoint(scope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, now.Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "changed_command" {
				c.OperationID = strings.Repeat("6", 32)
			}
			body, _ := json.Marshal(RuntimeCheckpointCollectRequest{Command: c, Grant: grant})
			path := checkpointPrefix + "collect"
			if scenario == "unknown" {
				body = append(body[:len(body)-1], []byte(",\"unknown\":true}")...)
			}
			if scenario == "query" {
				path += "?extra=1"
			}
			if scenario == "lookup" {
				body, _ = json.Marshal(c)
				path = checkpointPrefix + "collect-lookup"
			}
			node := c.NodeID
			if scenario == "foreign_node" {
				node = "other"
			}
			f := &checkpointCollectFake{bad: scenario == "invalid_result"}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}}
			req := httptest.NewRequest("POST", path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			valid := scenario == "valid" || scenario == "lookup"
			calls := 0
			if valid || scenario == "invalid_result" {
				calls = 1
			}
			if (w.Code == 200) != valid || f.calls != calls {
				t.Fatalf("code=%d calls=%d body=%s", w.Code, f.calls, w.Body.String())
			}
		})
	}
}
