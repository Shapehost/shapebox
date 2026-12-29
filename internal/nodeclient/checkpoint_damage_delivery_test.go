package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestDamageStopDelivery(t *testing.T) {
	r := damageStopFixture(t)
	v := r.Status
	id := r.Command.Candidate.Identity
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	stop := strings.Repeat("de", 16)
	end := r.CompletedAt.Add(time.Second)
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	v.Shutdown = damageStopShutdown(v, stop)
	if !r.MatchesRuntimeObservation(v) {
		t.Fatal("invalid fixture")
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	var grants, observations, completions atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		out := json.NewEncoder(w)
		switch q.URL.Path {
		case "/v1/nodes/commands/desired":
			out.Encode(machines.DesiredState{MachineID: source.MachineID, NodeID: source.NodeID, CurrentOperationID: v.OperationID, OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, DesiredState: "stopped", DesiredRevision: 3, AssignmentID: id.AssignmentID, StopOperationID: stop})
		case "/v1/nodes/commands/authorize-stop":
			var in map[string]string
			if json.NewDecoder(q.Body).Decode(&in) != nil || in["operation_id"] != v.OperationID || in["command_sha256"] != v.CommandSHA256 {
				t.Error("wrong authorization")
				return
			}
			hash, generation, when := v.CommandSHA256, id.NodeGenerationSHA256, time.Now()
			switch grants.Add(1) {
			case 1:
				hash = r.Command.MachineCommandSHA256
			case 2:
				generation = strings.Repeat("ed", 32)
			case 3:
				when = when.Add(-2 * executiongrant.MaxLifetime)
			}
			g, e := signer.SignStop(hash, source.NodeID, generation, v.OperationID, stop, when)
			if e != nil {
				t.Error(e)
				return
			}
			out.Encode(machines.StopAuthorization{Grant: g, StopOperationID: stop})
		case "/v1/nodes/commands/observe":
			var report machines.RuntimeObservation
			if json.NewDecoder(q.Body).Decode(&report) != nil || report.ReportKey != stop || report.Status.Shutdown == nil || report.Status.Shutdown.StopOperationID != stop || !r.MatchesRuntimeObservation(report.Status) {
				t.Error("wrong report")
				return
			}
			if observations.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			out.Encode(map[string]any{"receipt": machines.ObservationReceipt{ReportKey: stop, OperationID: v.OperationID, CommandSHA: v.CommandSHA256, NodeID: source.NodeID, MachineID: source.MachineID, ReceivedAt: end, Applied: true, ReservationsHeld: true, ReportedState: "stopped", ObservedState: "stopped"}})
		case "/v1/nodes/commands/stopped":
			completions.Add(1)
			out.Encode(map[string]any{"receipt": machines.StopCompletion{MachineID: source.MachineID, NodeID: source.NodeID, OperationID: stop, CreateOperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedState: "stopped", ReservationsHeld: true, ComputeReleased: true, CompletedAt: end}})
		default:
			t.Error("unexpected route", q.URL.Path)
		}
	}))
	calls := 0
	// Reopen on every attempt. A failed intent sync cannot reach the helper.
	// A failed proof sync cannot reach the control plane.
	for i, want := range []struct {
		grants, calls, reports, completions int
		failSync                            int
	}{
		{1, 0, 0, 0, 0}, // machine digest
		{2, 0, 0, 0, 0}, // generation
		{3, 0, 0, 0, 0}, // expired
		{4, 0, 0, 0, 1}, // intent file
		{5, 1, 0, 0, 0}, // helper unavailable
		{6, 2, 0, 0, 0}, // missing shutdown
		{7, 3, 0, 0, 0}, // changed UID
		{8, 4, 0, 0, 1}, // proof file
		{9, 5, 1, 0, 0}, // lost observation
		{9, 5, 2, 1, 0}, // retry proof only
		{9, 5, 2, 1, 0}, // already complete
	} {
		func() {
			c := open()
			defer c.Close()
			c.cfg.HelperSocket = "fixture"
			if i == 0 {
				if err := c.saveDamageStartupLocked(r, damageStartupAck(r)); err != nil {
					t.Fatal(err)
				}
			}
			helper := func(ctx context.Context, socket string, actual hostruntime.CheckpointDamageRecoveryResult, g executiongrant.Grant, op string) (hostruntime.PersistentStatus, error) {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 140*time.Second || time.Until(deadline) < 90*time.Second {
					t.Fatal("wrong helper budget")
				}
				calls++
				if socket != "fixture" || actual.SHA256() != r.SHA256() || op != stop || executiongrant.VerifyStopFor(signer.PublicKey(), g, v.CommandSHA256, source.NodeID, id.NodeGenerationSHA256, v.OperationID, op, time.Now()) != nil {
					t.Fatal("incorrect helper binding")
				}
				intent, ok, e := c.readDamageStop(r, stop)
				if e != nil || !ok || intent.Status != nil || intent.Completion != nil {
					t.Fatal("missing intent", e)
				}
				result := v
				switch calls {
				case 1:
					return hostruntime.PersistentStatus{}, errors.New("lost helper reply")
				case 2:
					result.Shutdown = nil
				case 3:
					result.Evidence.RuntimeUID++
				}
				return result, nil
			}
			fault := errors.New("interrupted stop sync")
			var err error
			func() {
				saved := journalSyncHook
				defer func() { journalSyncHook = saved }()
				if want.failSync != 0 {
					journalSyncHook = func(f *os.File) error {
						info, e := f.Stat()
						if e == nil && !info.IsDir() {
							return fault
						}
						return e
					}
				}
				c.SetRuntimeDamageStop(helper)
				c.lifecycleMu.Lock()
				err = c.retryDamageStopsLocked(t.Context())
				c.lifecycleMu.Unlock()
				if i < 9 {
					if !errors.Is(err, errDamageStopPending) || len(c.damageStopQueue) != 1 {
						t.Fatal("missing dispatch", i, err)
					}
					err = c.dispatchDamageStop(t.Context())
				} else if len(c.damageStopQueue) != 0 {
					t.Fatal("queued saved proof")
				}
			}()
			s, exists, e := c.readDamageStop(r, stop)
			if e != nil || errors.Is(err, fault) != (want.failSync != 0) || (err == nil) != (want.completions != 0) ||
				exists != (want.calls > 0) || (s.Status != nil) != (want.reports > 0) || (s.Completion != nil) != (want.completions > 0) ||
				int(grants.Load()) != want.grants || calls != want.calls || int(observations.Load()) != want.reports || int(completions.Load()) != want.completions {
				t.Fatal("stage", i, err, e, grants.Load(), calls, observations.Load(), completions.Load())
			}
			if exists {
				other := r
				other.Runtime.PID++
				if other.SHA256() == "" || validDamageStopState(s, other, stop) {
					t.Fatal("rebound to different process")
				}
			}
		}()
	}
}

func TestDamageStopBinding(t *testing.T) {
	r := damageStopFixture(t)
	stop := strings.Repeat("de", 16)
	now := time.Now().UTC()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	g, e := signer.SignStop(r.Status.CommandSHA256, r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID, r.Command.Candidate.Identity.NodeGenerationSHA256, r.Status.OperationID, stop, now)
	if e != nil {
		t.Fatal(e)
	}
	auth := machines.StopAuthorization{Grant: g, StopOperationID: stop}
	if !damageStopGrantBound(auth, r, stop, now) || damageStopGrantBound(auth, r, stop, g.Payload.ExpiresAt) {
		t.Fatal("grant lifetime")
	}
	for _, change := range []func(*machines.StopAuthorization){
		func(a *machines.StopAuthorization) { a.StopOperationID = r.Status.OperationID },
		func(a *machines.StopAuthorization) { a.Grant.Payload.StopOperationID = r.Status.OperationID },
		func(a *machines.StopAuthorization) { a.Grant.Payload.CommandSHA256 = r.Command.MachineCommandSHA256 },
		func(a *machines.StopAuthorization) { a.Grant.Payload.NodeGenerationSHA256 = "" },
		func(a *machines.StopAuthorization) { a.Grant.Payload.DeleteOperationID = stop },
		func(a *machines.StopAuthorization) { a.Grant.Payload.ExpiresAt = g.Payload.ExpiresAt.Add(time.Second) },
	} {
		bad := auth
		change(&bad)
		if damageStopGrantBound(bad, r, stop, now) {
			t.Fatal("foreign grant")
		}
	}
	s := stopState{Version: 2, RecoveryResultSHA256: r.SHA256(), OperationID: r.Status.OperationID, CommandSHA256: r.Status.CommandSHA256, StopOperationID: stop}
	other := r
	other.Runtime.PID++
	if !validDamageStopState(s, r, stop) || other.SHA256() == "" || validDamageStopState(s, other, stop) {
		t.Fatal("process binding")
	}
	s.Version = 1
	s.RecoveryResultSHA256 = ""
	if validDamageStopState(s, r, stop) {
		t.Fatal("legacy intent")
	}
}

func damageStopShutdown(v hostruntime.PersistentStatus, stop string) *hostruntime.ShutdownEvidence {
	return &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: stop, StartOperationID: v.OperationID, StartCommandSHA256: v.CommandSHA256, GuestBootID: v.GuestBootID, ProcessExited: true, Forced: true, Outcome: "forced_termination"}
}

func TestDamageStopDispatch(t *testing.T) {
	c := &Client{}
	if err := c.dispatchDamageStop(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, b := damageStopHint{"first", "a"}, damageStopHint{"second", "b"}
	c.lifecycleMu.Lock()
	c.queueDamageStopLocked(a)
	c.queueDamageStopLocked(a)
	c.queueDamageStopLocked(b)
	if c.dispatchDamageStop(t.Context()) != nil || len(c.damageStopQueue) != 2 {
		t.Fatal("busy worker changed queue")
	}
	c.lifecycleMu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(c.dispatchDamageStop(ctx), context.Canceled) || len(c.damageStopQueue) != 2 {
		t.Fatal("canceled dispatch")
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	failures := 0
	c.RunDamageRecoveryWorker(ctx, func() { failures++; cancel() })
	if failures != 1 || len(c.damageStopQueue) != 1 || c.damageStopQueue[0] != b {
		t.Fatal("failed owner blocked queue")
	}
}
