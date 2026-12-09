package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type suspendRecoveryHarness struct {
	t                              *testing.T
	command                        hostruntime.SuspendCommand
	signer                         *executiongrant.Signer
	reportStatus                   int
	probeStatus                    int
	grants, suspends, reports      int
	probes, observations, observed int
	// mutateGrant changes the probe grant's binding before it is signed.
	mutateGrant func(scope, hash, node, generation, operation *string)
	mutateProbe func(*hostruntime.SuspendRecoveryProbe)
	// grantBeyond signs the probe grant this much past the probe's expiry.
	grantBeyond time.Duration
	posted      hostruntime.SuspendRecoveryObservation
	open        func() *Client
}

func newSuspendRecoveryHarness(t *testing.T) *suspendRecoveryHarness {
	t.Helper()
	command, _ := nodeCheckpointFixture()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	x := &suspendRecoveryHarness{t: t, command: command, signer: signer}
	x.open, _ = commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/next":
			json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: command.CheckpointID, NodeID: command.Source.NodeID, State: "suspending", SuspendCommand: &command}})
		case "/v1/nodes/checkpoints/suspend-authorize":
			x.grants++
			now := time.Now().UTC()
			g, _ := signer.SignCheckpoint(executiongrant.CheckpointSuspendScope, command.SHA256(), command.Source.NodeID, command.Source.NodeGenerationSHA256, command.Source.SuspendOperationID, now, now.Add(30*time.Second))
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		case "/v1/nodes/checkpoints/suspend-failure":
			x.reports++
			if x.reportStatus != 0 {
				http.Error(w, `{"error":"x"}`, x.reportStatus)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"recorded": true, "replay": false})
		case "/v1/nodes/checkpoints/suspend-recovery-probe":
			x.probes++
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["checkpoint_id"] != command.CheckpointID || in["command_sha256"] != command.SHA256() || len(in) != 2 {
				t.Error("probe request", in)
			}
			if x.probeStatus != 0 {
				http.Error(w, `{"error":"x"}`, x.probeStatus)
				return
			}
			now := time.Now().UTC()
			q := hostruntime.SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: command, IssuedAt: now, ExpiresAt: now.Add(hostruntime.SuspendRecoveryProbeWindow)}
			if x.mutateProbe != nil {
				x.mutateProbe(&q)
			}
			scope, hash, node, generation, operation := executiongrant.CheckpointSuspendRecoveryProbeScope, q.SHA256(), command.Source.NodeID, command.Source.NodeGenerationSHA256, command.Source.SuspendOperationID
			if x.mutateGrant != nil {
				x.mutateGrant(&scope, &hash, &node, &generation, &operation)
			}
			g, e := signer.SignCheckpoint(scope, hash, node, generation, operation, now, q.ExpiresAt.Add(x.grantBeyond))
			if e != nil {
				t.Error(e)
			}
			json.NewEncoder(w).Encode(map[string]any{"probe": q, "grant": g})
		case "/v1/nodes/checkpoints/suspend-recovery-observed":
			x.observed++
			var in hostruntime.SuspendRecoveryObservation
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(in.Probe) {
				t.Error("invalid observation posted")
			}
			x.posted = in
			json.NewEncoder(w).Encode(map[string]any{"observation": in, "replay": false})
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	return x
}

// client opens a client with a suspend that always fails with a retained
// cause and the S2 helper probe installed (R1, or the observer's error).
func (x *suspendRecoveryHarness) client(observer SuspendRecoveryObserver) *Client {
	c := x.open()
	x.t.Cleanup(func() { c.Close() })
	c.cfg.HelperSocket = "/fixture"
	c.SetCheckpointRuntime(CheckpointRuntime{SuspendLookup: func(context.Context, string, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
		return hostruntime.SuspendResult{}, false, nil
	}, Suspend: func(context.Context, string, hostruntime.SuspendCommand, executiongrant.Grant) (hostruntime.SuspendResult, error) {
		x.suspends++
		return hostruntime.SuspendResult{}, retainedCause("snapshot_create", "deadline_exceeded")
	}})
	if observer != nil {
		c.SetSuspendRecoveryObserver(observer)
	}
	return c
}

func (x *suspendRecoveryHarness) r1Observer(t *testing.T) SuspendRecoveryObserver {
	return func(_ context.Context, socket string, q hostruntime.SuspendRecoveryProbe, g executiongrant.Grant) (hostruntime.SuspendRecoveryObservation, error) {
		x.observations++
		src := q.Suspend.Source
		if socket != "/fixture" || executiongrant.VerifyCheckpointFor(x.signer.PublicKey(), g, executiongrant.CheckpointSuspendRecoveryProbeScope, q.SHA256(), src.NodeID, src.NodeGenerationSHA256, src.SuspendOperationID, time.Now().UTC()) != nil {
			t.Error("observer got another grant")
		}
		o := hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResidueOwnerLost, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: time.Now().UTC()}
		return o, nil
	}
}

// CKP-105 follow-up S2 at the node: once the CP has recorded the retained
// suspend's typed failure, the delivery asks the CP for a probe, checks its
// binding (scope, digest, node, the suspend's node generation and the
// suspend operation, its own suspend command), asks the helper and posts the
// observation. It never authorizes or calls suspend again, never fails the
// delivery, and asks at most once per spacing interval.
func TestSuspendRecoveryProbeDelivery(t *testing.T) {
	x := newSuspendRecoveryHarness(t)
	c := x.client(x.r1Observer(t))
	if e := c.ReconcileCheckpoints(context.Background()); e == nil {
		t.Fatal("the first failure is hidden")
	}
	if x.grants != 1 || x.suspends != 1 || x.reports != 1 || x.probes != 0 {
		t.Fatalf("first pass: grants %d suspends %d reports %d probes %d", x.grants, x.suspends, x.reports, x.probes)
	}
	if e := c.ReconcileCheckpoints(context.Background()); e != nil {
		t.Fatal(e)
	}
	if x.probes != 1 || x.observations != 1 || x.observed != 1 || x.posted.Class != hostruntime.SuspendResidueOwnerLost || x.grants != 1 || x.suspends != 1 {
		t.Fatalf("second pass: probes %d observations %d observed %d grants %d suspends %d", x.probes, x.observations, x.observed, x.grants, x.suspends)
	}
	// Spaced: the next pass makes no probe request.
	if e := c.ReconcileCheckpoints(context.Background()); e != nil || x.probes != 1 {
		t.Fatal("probe not spaced", x.probes, e)
	}
	c.mu.Lock()
	advertised := c.suspendRecoveryAdvertised()
	c.mu.Unlock()
	if !advertised {
		t.Fatal("capability not advertised with the probe installed")
	}
	// A new agent process probes again (the CP decides whether one is due).
	c.Close()
	c2 := x.client(x.r1Observer(t))
	if e := c2.ReconcileCheckpoints(context.Background()); e != nil || x.probes != 2 || x.grants != 1 || x.suspends != 1 {
		t.Fatal("restarted agent", x.probes, e)
	}
}

// Every refusal or mismatch is logged and changes nothing: no helper call on
// a CP refusal (404/403 unsupported, 409 not due) or a probe whose binding is
// not this suspend's; no probe at all without a recorded report or without
// the helper probe installed.
func TestSuspendRecoveryProbeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		probeStatus int
		grant       func(scope, hash, node, generation, operation *string)
		probe       func(*hostruntime.SuspendRecoveryProbe)
		beyond      time.Duration
	}{
		{name: "unsupported", probeStatus: 404},
		{name: "browser router", probeStatus: 403},
		{name: "not due", probeStatus: 409},
		{name: "suspend scope", grant: func(s, h, _, _, _ *string) { *s = executiongrant.CheckpointSuspendScope }},
		{name: "other digest", grant: func(_, h, _, _, _ *string) { *h = strings.Repeat("0", 64) }},
		{name: "other generation", grant: func(_, _, _, g, _ *string) { *g = strings.Repeat("0", 64) }},
		{name: "start operation", grant: func(_, _, _, _, o *string) { *o = strings.Repeat("0", 32) }},
		{name: "other node", grant: func(_, _, n, _, _ *string) { *n = "node-other" }},
		{name: "grant outlives probe", beyond: 5 * time.Second, probe: func(q *hostruntime.SuspendRecoveryProbe) {
			q.ExpiresAt = q.IssuedAt.Add(10 * time.Second)
		}},
		{name: "other suspend", probe: func(q *hostruntime.SuspendRecoveryProbe) {
			q.Suspend.Source.GuestBootID = "00000000-0000-0000-0000-000000000000"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newSuspendRecoveryHarness(t)
			x.probeStatus, x.mutateGrant, x.mutateProbe, x.grantBeyond = tc.probeStatus, tc.grant, tc.probe, tc.beyond
			c := x.client(x.r1Observer(t))
			c.ReconcileCheckpoints(context.Background())
			if e := c.ReconcileCheckpoints(context.Background()); e != nil {
				t.Fatal("a probe outcome failed the delivery", e)
			}
			if x.probes != 1 || x.observations != 0 || x.observed != 0 || x.suspends != 1 {
				t.Fatalf("probes %d observations %d observed %d suspends %d", x.probes, x.observations, x.observed, x.suspends)
			}
		})
	}
	t.Run("report unsupported", func(t *testing.T) {
		x := newSuspendRecoveryHarness(t)
		x.reportStatus = 404
		c := x.client(x.r1Observer(t))
		c.ReconcileCheckpoints(context.Background())
		if e := c.ReconcileCheckpoints(context.Background()); e != nil || x.probes != 0 {
			t.Fatal("probe without a recorded report", x.probes, e)
		}
	})
	t.Run("no helper probe", func(t *testing.T) {
		x := newSuspendRecoveryHarness(t)
		c := x.client(nil)
		c.ReconcileCheckpoints(context.Background())
		if e := c.ReconcileCheckpoints(context.Background()); e != nil || x.probes != 0 {
			t.Fatal("probe without the helper probe", x.probes, e)
		}
		c.mu.Lock()
		advertised := c.suspendRecoveryAdvertised()
		c.mu.Unlock()
		if advertised {
			t.Fatal("capability advertised without the probe")
		}
	})
	t.Run("old helper", func(t *testing.T) {
		// A helper without the route answers 404: logged, nothing posted.
		x := newSuspendRecoveryHarness(t)
		c := x.client(func(context.Context, string, hostruntime.SuspendRecoveryProbe, executiongrant.Grant) (hostruntime.SuspendRecoveryObservation, error) {
			x.observations++
			return hostruntime.SuspendRecoveryObservation{}, errors.New("helper probe rejected: 404")
		})
		c.ReconcileCheckpoints(context.Background())
		if e := c.ReconcileCheckpoints(context.Background()); e != nil || x.observations != 1 || x.observed != 0 || x.suspends != 1 {
			t.Fatal("old helper", x.observed, e)
		}
	})
	t.Run("invalid observation", func(t *testing.T) {
		x := newSuspendRecoveryHarness(t)
		c := x.client(func(_ context.Context, _ string, q hostruntime.SuspendRecoveryProbe, _ executiongrant.Grant) (hostruntime.SuspendRecoveryObservation, error) {
			x.observations++
			// R1 needs the live runtime: not valid for its class.
			return hostruntime.SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: hostruntime.SuspendResiduePausedUnpublished, Residue: []hostruntime.SuspendResidueObject{}, ObservedAt: time.Now().UTC()}, nil
		})
		c.ReconcileCheckpoints(context.Background())
		if e := c.ReconcileCheckpoints(context.Background()); e != nil || x.observations != 1 || x.observed != 0 {
			t.Fatal("invalid observation posted", x.observed, e)
		}
	})
}
