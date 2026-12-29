package localhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func helperDamageStopRequest(t testing.TB, signer *executiongrant.Signer) damageStopRequest {
	t.Helper()
	prev := helperRecoveryProbe().Resume
	_, fence := transitiontest.DamageFence(prev.Command, strings.Repeat("6", 32), strings.Repeat("f1", 16))
	id := checkpoint.ResumeIdentity{OperationID: strings.Repeat("ab", 16), AssignmentID: strings.Repeat("cd", 16), AssignmentEpoch: 1, MachineGeneration: prev.Command.Identity.MachineGeneration + 1, NodeGenerationSHA256: prev.Command.Identity.NodeGenerationSHA256}
	cmd := hostruntime.CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("9", 64), Candidate: hostruntime.CheckpointDamageCandidate{Version: 1, Fence: fence, FenceSHA256: fence.SHA256(), Source: checkpoint.DamageSourceOwnerDisks, Identity: id, IssuedAt: fence.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}}
	v := prev.Status
	v.OperationID, v.CommandSHA256 = id.OperationID, cmd.SHA256()
	v.GuestBootID = "41234567-89ab-cdef-0123-456789abcdee"
	v.Evidence.GuestBootID = v.GuestBootID
	v.Evidence.RuntimeUID = 65538
	v.StartedAt = fence.CompletedAt.Add(time.Second)
	runtime := prev.Runtime
	runtime.OperationID, runtime.CommandSHA256 = v.OperationID, v.CommandSHA256
	startup := hostruntime.CheckpointDamageRecoveryResult{Version: 1, Command: cmd, Status: v, Runtime: runtime, CurrentCompatibility: prev.Command.Manifest.Compatibility, CompletedAt: v.StartedAt.Add(time.Second), ProcessStateLost: true}
	if startup.SHA256() == "" {
		t.Fatal("invalid damage startup", cmd.Valid(), v.ValidObservation())
	}
	stop := strings.Repeat("de", 16)
	grant, e := signer.SignStop(v.CommandSHA256, prev.Command.Manifest.Source.NodeID, id.NodeGenerationSHA256, v.OperationID, stop, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return damageStopRequest{startup, grant, stop}
}

type damageStopFake struct {
	runtimeFake
	calls int
	bad   bool
}

func (m *damageStopFake) StopCheckpointDamageRuntime(ctx context.Context, r hostruntime.CheckpointDamageRecoveryResult, id string, g executiongrant.Grant, trust func() (string, string)) (hostruntime.PersistentStatus, error) {
	m.calls++
	v := r.Status
	key, node := trust()
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(g.Payload.ExpiresAt) || executiongrant.VerifyStopFor(key, g, v.CommandSHA256, node, r.Command.Candidate.Identity.NodeGenerationSHA256, v.OperationID, id, time.Now()) != nil {
		return hostruntime.PersistentStatus{}, executiongrant.ErrInvalid
	}
	end := r.CompletedAt.Add(time.Second)
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	if !m.bad {
		v.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: id, StartOperationID: v.OperationID, StartCommandSHA256: v.CommandSHA256, GuestBootID: v.GuestBootID, Forced: true, ProcessExited: true, Outcome: "forced_termination"}
	}
	return v, nil
}

func TestDamageStopTransport(t *testing.T) {
	signer := sec15Signer(t)
	other := sec15Signer(t)
	base := helperDamageStopRequest(t, signer)
	for _, kind := range []string{"valid", "rotated", "wrong_key", "node", "expired", "scope", "generation", "machine", "stop", "startup", "historical", "unsupported", "shutdown", "unknown", "query"} {
		t.Run(kind, func(t *testing.T) {
			in := base
			p := in.Grant.Payload
			m := &damageStopFake{}
			h := &runtimeHandler{manager: m, trust: RuntimeTrust{NodeID: p.NodeID, PublicKey: signer.PublicKey()}}
			var body any = &in
			path := checkpointPrefix + "damage-stop"
			want, calls := http.StatusForbidden, 0
			var e error
			switch kind {
			case "valid":
				want, calls = 200, 1
			case "rotated":
				h.trust = RuntimeTrust{NodeID: p.NodeID, PublicKey: other.PublicKey(), RetiredPublicKeys: []string{signer.PublicKey()}}
				want, calls = 200, 1
			case "wrong_key":
				h.trust.PublicKey = other.PublicKey()
			case "node":
				h.trust.NodeID = "other"
			case "expired":
				in.Grant, e = signer.SignStop(p.CommandSHA256, p.NodeID, p.NodeGenerationSHA256, p.OperationID, p.StopOperationID, time.Now().Add(-2*time.Minute))
			case "scope":
				in.Grant, e = signer.Sign(p.CommandSHA256, p.NodeID, p.NodeGenerationSHA256, p.OperationID, time.Now())
			case "generation":
				in.Grant, e = signer.SignStop(p.CommandSHA256, p.NodeID, strings.Repeat("4", 64), p.OperationID, p.StopOperationID, time.Now())
			case "machine":
				in.Grant, e = signer.SignStop(in.Startup.Command.MachineCommandSHA256, p.NodeID, p.NodeGenerationSHA256, p.OperationID, p.StopOperationID, time.Now())
			case "stop":
				in.StopOperationID = strings.Repeat("ef", 16)
			case "startup":
				in.Startup.Runtime.PID = 0
				want = 400
			case "historical":
				h.historicalGeneration = p.NodeGenerationSHA256
			case "unsupported":
				h.manager = &runtimeFake{}
				want = 409
			case "shutdown":
				m.bad = true
				want, calls = 409, 1
			case "unknown":
				body = map[string]any{"startup": in.Startup, "grant": in.Grant, "stop_operation_id": in.StopOperationID, "replayed": true}
				want = 400
			case "query":
				path += "?"
				want = 400
			}
			if e != nil {
				t.Fatal(e)
			}
			w := sec15Post(h, path, body)
			if w.Code != want || m.calls != calls || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, m.calls)
			}
			if want == 200 {
				var reply damageStopReply
				if json.Unmarshal(w.Body.Bytes(), &reply) != nil || !reply.matches(in) {
					t.Fatal("unbound proof")
				}
				in.Startup.Runtime.StartTicks++
				if reply.matches(in) {
					t.Fatal("foreign process")
				}
			}
		})
	}
}
