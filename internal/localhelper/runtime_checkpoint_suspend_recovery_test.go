package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// helperSuspendRecoveryProbe is a probe of helperRecoveryCommands' suspend.
func helperSuspendRecoveryProbe() hostruntime.SuspendRecoveryProbe {
	s, _, _ := helperRecoveryCommands()
	now := time.Now().UTC()
	return hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
}

// helperSuspendObservation is an R1 observation of q, as the manager returns it.
func helperSuspendObservation(q hostruntime.SuspendRecoveryProbe) hostruntime.SuspendRecoveryObservation {
	s := q.Suspend.Source
	runtime := checkpoint.RuntimeIdentity{OperationID: s.StartOperationID, CommandSHA256: s.StartCommandSHA256, HostBootID: q.Suspend.Compatibility.HostBootID, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}
	residue := []hostruntime.SuspendResidueObject{{Name: "jail/checkpoint-" + q.Suspend.CheckpointID + "-memory.bin", Device: 1, Inode: 10, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + q.Suspend.CheckpointID + "-state.bin", Device: 1, Inode: 11, Bytes: 14749}}
	return hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResiduePausedUnpublished, Runtime: &runtime, VMState: "Paused", Residue: residue, ObservedAt: time.Now().UTC()}
}

type suspendRecoveryObserverFake struct {
	runtimeFake
	calls     int
	bad       bool
	undecided bool
	// until, when set, is waited out inside the call: the grant expires
	// while the manager observes.
	until time.Time
}

func (f *suspendRecoveryObserverFake) ProbeSuspendRecovery(_ context.Context, q hostruntime.SuspendRecoveryProbe) (hostruntime.SuspendRecoveryObservation, error) {
	f.calls++
	time.Sleep(time.Until(f.until))
	if f.undecided {
		return hostruntime.SuspendRecoveryObservation{}, hostruntime.ErrSuspendRecoveryUndecided
	}
	o := helperSuspendObservation(q)
	if f.bad {
		// R1 with a store trace contradicts its class.
		o.Store.Stage = true
	}
	return o, nil
}

// The probe route verifies its own scope over the probe digest, the node, the
// suspend's node generation and the suspend operation, before the manager and
// again before answering. It is historical: it never asks for the current
// generation. A suspend grant for the same operation, any other scope, an
// expired or over-long grant, another node, another operation, a changed
// probe and an unknown field are refused before the manager; an undecided
// probe is a 409 with its own body; an observation that does not fit its
// class is never returned.
func TestSuspendRecoveryProbeHelperDedicatedAuthority(t *testing.T) {
	for _, scenario := range []string{"valid", "suspend_scope", "abort_scope", "recovery_scope", "expired", "beyond_probe", "other_node", "other_operation", "other_generation", "changed_probe", "unknown", "invalid_result", "undecided", "unmanaged", "foreign_helper", "expires_during_call"} {
		t.Run(scenario, func(t *testing.T) {
			q := helperSuspendRecoveryProbe()
			if !q.Valid() || !helperSuspendObservation(q).ValidFor(q) {
				t.Fatal("fixture")
			}
			signer := sec15Signer(t)
			s := q.Suspend.Source
			scope, node, generation, operation := executiongrant.CheckpointSuspendRecoveryProbeScope, s.NodeID, s.NodeGenerationSHA256, s.SuspendOperationID
			hash := q.SHA256()
			now := time.Now().UTC()
			until := q.ExpiresAt
			switch scenario {
			case "suspend_scope":
				scope, hash = executiongrant.CheckpointSuspendScope, q.Suspend.SHA256()
			case "abort_scope":
				scope = executiongrant.CheckpointAbortScope
			case "recovery_scope":
				scope = executiongrant.CheckpointRecoveryProbeScope
			case "expired":
				now, until = now.Add(-2*time.Minute), now.Add(-2*time.Minute+20*time.Second)
			case "beyond_probe":
				// A grant that outlives its probe.
				q.ExpiresAt = q.IssuedAt.Add(10 * time.Second)
				hash = q.SHA256()
				until = q.ExpiresAt.Add(time.Second)
			case "other_node":
				node = "other"
			case "other_operation":
				operation = s.StartOperationID
			case "other_generation":
				generation = strings.Repeat("e", 64)
			case "expires_during_call":
				until = now.Add(1500 * time.Millisecond)
			}
			grant, err := signer.SignCheckpoint(scope, hash, node, generation, operation, now, until)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "changed_probe" {
				q.ChallengeID = strings.Repeat("6", 32)
			}
			raw, _ := json.Marshal(RuntimeSuspendRecoveryProbeRequest{Probe: q, Grant: grant})
			if scenario == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(",\"extra\":true}")...)
			}
			fake := &suspendRecoveryObserverFake{bad: scenario == "invalid_result", undecided: scenario == "undecided"}
			if scenario == "expires_during_call" {
				fake.until = until.Add(100 * time.Millisecond)
			}
			helperNode := s.NodeID
			if scenario == "foreign_helper" {
				// Probe and grant both name another node: this helper's
				// trust is for its own node only (review rv964).
				helperNode = "node-other"
			}
			var manager any = fake
			if scenario == "unmanaged" {
				manager = &runtimeFake{}
			}
			h := runtimeHandler{manager: manager.(persistentRuntime), trust: RuntimeTrust{NodeID: helperNode, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Error("historical probe demanded the current generation")
				return hostruntime.GenerationObservation{}, nil
			}}
			request := httptest.NewRequest("POST", checkpointPrefix+"suspend-recovery-probe", bytes.NewReader(raw))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			switch scenario {
			case "valid":
				var out hostruntime.SuspendRecoveryObservation
				if response.Code != 200 || fake.calls != 1 || json.Unmarshal(response.Body.Bytes(), &out) != nil || !out.ValidFor(q) || out.Class != hostruntime.SuspendResiduePausedUnpublished {
					t.Fatal(response.Code, response.Body.String())
				}
			case "undecided":
				if response.Code != 409 || fake.calls != 1 || strings.TrimSpace(response.Body.String()) != suspendRecoveryUndecided {
					t.Fatal(response.Code, response.Body.String())
				}
			case "invalid_result", "expires_during_call":
				if response.Code != 409 || fake.calls != 1 || strings.Contains(response.Body.String(), "paused_unpublished") {
					t.Fatal(response.Code, response.Body.String())
				}
			case "unmanaged":
				if response.Code != 409 {
					t.Fatal(response.Code, response.Body.String())
				}
			default:
				if response.Code == 200 || fake.calls != 0 {
					t.Fatalf("refused probe answered %d, observer calls %d", response.Code, fake.calls)
				}
			}
		})
	}
}

// The node's client refuses an answer that is not bound to its probe.
func TestSuspendRecoveryObservationBinding(t *testing.T) {
	q := helperSuspendRecoveryProbe()
	o := helperSuspendObservation(q)
	if !o.ValidFor(q) || o.SHA256() == "" {
		t.Fatal("fixture")
	}
	other := q
	other.ChallengeID = strings.Repeat("6", 32)
	if o.ValidFor(other) {
		t.Fatal("observation valid for another probe")
	}
	mutate := map[string]func(*hostruntime.SuspendRecoveryObservation){
		"class unknown": func(o *hostruntime.SuspendRecoveryObservation) { o.Class = "stopped" },
		"R1 running":    func(o *hostruntime.SuspendRecoveryObservation) { o.VMState = "Running" },
		"R0 with residue": func(o *hostruntime.SuspendRecoveryObservation) {
			o.Class, o.VMState = hostruntime.SuspendResidueRunningUnpublished, "Running"
		},
		"R4 with runtime":  func(o *hostruntime.SuspendRecoveryObservation) { o.Class = hostruntime.SuspendResidueOwnerLost },
		"R2 without trace": func(o *hostruntime.SuspendRecoveryObservation) { o.Class = hostruntime.SuspendResiduePublicationTraced },
		"R3 without exit": func(o *hostruntime.SuspendRecoveryObservation) {
			o.Class, o.Runtime, o.VMState = hostruntime.SuspendResidueSourceExited, nil, ""
		},
		"foreign residue name": func(o *hostruntime.SuspendRecoveryObservation) { o.Residue[0].Name = "jail/vmlinux" },
		"other checkpoint": func(o *hostruntime.SuspendRecoveryObservation) {
			o.Residue[0].Name = "jail/checkpoint-" + strings.Repeat("1", 32) + "-memory.bin"
		},
		"unsorted residue": func(o *hostruntime.SuspendRecoveryObservation) {
			o.Residue[0], o.Residue[1] = o.Residue[1], o.Residue[0]
		},
		"duplicate residue":    func(o *hostruntime.SuspendRecoveryObservation) { o.Residue[1] = o.Residue[0] },
		"zero inode":           func(o *hostruntime.SuspendRecoveryObservation) { o.Residue[0].Inode = 0 },
		"nil residue":          func(o *hostruntime.SuspendRecoveryObservation) { o.Residue = nil },
		"runtime of another":   func(o *hostruntime.SuspendRecoveryObservation) { o.Runtime.OperationID = strings.Repeat("1", 32) },
		"state without owner":  func(o *hostruntime.SuspendRecoveryObservation) { o.Runtime = nil },
		"unknown vm state":     func(o *hostruntime.SuspendRecoveryObservation) { o.VMState = "Not started" },
		"observed after probe": func(o *hostruntime.SuspendRecoveryObservation) { o.ObservedAt = q.ExpiresAt },
		"request digest":       func(o *hostruntime.SuspendRecoveryObservation) { o.RequestSHA256 = strings.Repeat("0", 64) },
	}
	for name, f := range mutate {
		c := helperSuspendObservation(q)
		c.Residue = append([]hostruntime.SuspendResidueObject(nil), c.Residue...)
		r := *c.Runtime
		c.Runtime = &r
		f(&c)
		if c.ValidFor(q) {
			t.Error(name, "accepted")
		}
	}
	// A suspend grant's digest is never a probe digest.
	if q.SHA256() == q.Suspend.SHA256() {
		t.Fatal("probe digest equals suspend digest")
	}
}
