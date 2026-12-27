package nodeclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestDamageStopReplay(t *testing.T) {
	r := damageStopFixture(t)
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	stop := strings.Repeat("de", 16)
	end := r.CompletedAt.Add(time.Second)
	v := r.Status
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	s := stopState{Version: 1, OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, StopOperationID: stop, Status: &v}
	report, _ := json.Marshal(machines.RuntimeObservation{ReportKey: stop, OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedAt: end, Status: v})
	result, _ := json.Marshal(machines.StopResult{StopOperationID: stop, CommandSHA256: v.CommandSHA256, Status: v})
	var observations, completions atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		raw, e := io.ReadAll(q.Body)
		if e != nil {
			t.Error(e)
			return
		}
		switch q.URL.Path {
		case "/v1/nodes/commands/observe":
			if !bytes.Equal(raw, report) {
				t.Error("changed report")
				return
			}
			n := observations.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			a := machines.ObservationReceipt{ReportKey: stop, OperationID: v.OperationID, CommandSHA: v.CommandSHA256, NodeID: source.NodeID, MachineID: source.MachineID, ReceivedAt: end, Applied: n != 2, ReservationsHeld: true, ReportedState: "stopped", ObservedState: "stopped"}
			if n == 3 {
				a.CommandSHA = r.Command.MachineCommandSHA256
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": a, "replayed": true})
		case "/v1/nodes/commands/stopped":
			if !bytes.Equal(raw, result) {
				t.Error("changed completion")
				return
			}
			n := completions.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			a := machines.StopCompletion{MachineID: source.MachineID, NodeID: source.NodeID, OperationID: stop, CreateOperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedState: "stopped", ReservationsHeld: true, ComputeReleased: n != 2, CompletedAt: end}
			json.NewEncoder(w).Encode(map[string]any{"receipt": a, "replayed": true})
		default:
			t.Error("unexpected route", q.URL.Path)
		}
	}))
	flush := func(c *Client) error {
		c.lifecycleMu.Lock()
		defer c.lifecycleMu.Unlock()
		return c.flushDamageStopLocked(t.Context(), r, stop)
	}
	func() {
		c := open()
		defer c.Close()
		if flush(c) == nil {
			t.Fatal("missing proof")
		}
		intent := s
		intent.Status = nil
		if err := c.saveStop(intent); err != nil {
			t.Fatal(err)
		}
		if flush(c) == nil || observations.Load() != 0 || completions.Load() != 0 {
			t.Fatal("sent intent")
		}
		if err := c.saveStop(s); err != nil {
			t.Fatal(err)
		}
	}()
	// Each failed attempt reopens from disk. No priority listing, inbox
	// command or helper is available, even after the completion was lost.
	for i, want := range []int32{0, 0, 0, 1, 2, 3, 3} {
		func() {
			c := open()
			defer c.Close()
			err := flush(c)
			done := i >= 5
			if (err == nil) != done || observations.Load() != min(int32(i+1), 6) || completions.Load() != want {
				t.Fatal("attempt", i, err, observations.Load(), completions.Load())
			}
			got, ok, e := c.readDamageStop(r, stop)
			if e != nil || !ok || got.Status == nil || (got.Completion != nil) != done {
				t.Fatal("saved stage", i, e)
			}
		}()
	}
}
