package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestDamageStopReplay(t *testing.T) {
	r := damageStopFixture(t)
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	stop := strings.Repeat("de", 16)
	end := r.CompletedAt.Add(time.Second)
	v := r.Status
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	v.Shutdown = damageStopShutdown(v, stop)
	s := stopState{Version: 2, RecoveryResultSHA256: r.SHA256(), OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, StopOperationID: stop, Status: &v}
	report, _ := json.Marshal(machines.RuntimeObservation{ReportKey: stop, OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedAt: end, Status: v})
	result, _ := json.Marshal(machines.StopResult{StopOperationID: stop, CommandSHA256: v.CommandSHA256, Status: v})
	var observations, completions atomic.Int32
	var mismatch atomic.Bool
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		raw, e := io.ReadAll(q.Body)
		if e != nil {
			t.Error(e)
			return
		}
		switch q.URL.Path {
		case "/v1/nodes/commands/next":
			json.NewEncoder(w).Encode(map[string]any{"command": nil})
		case "/v1/nodes/commands/desired":
			var in map[string]string
			if json.Unmarshal(raw, &in) != nil || in["operation_id"] != v.OperationID || in["command_sha256"] != v.CommandSHA256 {
				t.Error("wrong assignment")
				return
			}
			d := machines.DesiredState{MachineID: source.MachineID, NodeID: source.NodeID, CurrentOperationID: v.OperationID, OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, DesiredState: "stopped", DesiredRevision: 3, AssignmentID: r.Command.Candidate.Identity.AssignmentID, StopOperationID: stop}
			if mismatch.Load() {
				d.AssignmentID = source.AssignmentID
			}
			json.NewEncoder(w).Encode(d)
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
		configureLifecycle(c,
			func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
				panic("unexpected lookup")
			},
			func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PersistentStatus, error) {
				panic("unexpected start")
			},
			func(context.Context, string, machines.Command, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
				panic("unexpected ordinary stop")
			})
		c.SetRuntimeDamageStop(func(context.Context, string, hostruntime.CheckpointDamageRecoveryResult, executiongrant.Grant, string) (hostruntime.PersistentStatus, error) {
			panic("replay attempted shutdown")
		})
		return c.ReconcileLifecycle(t.Context())
	}
	func() {
		c := open()
		defer c.Close()
		if err := flush(c); err != nil {
			t.Fatal(err)
		}
		if err := c.saveDamageStartupLocked(r, damageStartupAck(r)); err != nil {
			t.Fatal(err)
		}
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
		path := filepath.Join(c.cfg.StateDirectory, "runtime-stops", v.OperationID+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		damaged := append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"status":null}`)...)
		if err = os.WriteFile(path, damaged, 0600); err != nil {
			t.Fatal(err)
		}
		c.damageStopQueue = nil
		if flush(c) == nil || len(c.damageStopQueue) != 0 || observations.Load() != 0 {
			t.Fatal("ambiguous proof queued")
		}
		if got, e := os.ReadFile(path); e != nil || !bytes.Equal(got, damaged) {
			t.Fatal("changed damaged proof", e)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		mismatch.Store(true)
		if flush(c) == nil || observations.Load() != 0 {
			t.Fatal("wrong assignment")
		}
		mismatch.Store(false)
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

func damageStartupAck(r hostruntime.CheckpointDamageRecoveryResult) machines.DamageStartupReceipt {
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	return machines.DamageStartupReceipt{ResultSHA256: r.SHA256(), Observation: machines.ObservationReceipt{ReportKey: r.Status.OperationID, OperationID: r.Status.OperationID, CommandSHA: r.Status.CommandSHA256, MachineID: source.MachineID, NodeID: source.NodeID, ReceivedAt: r.CompletedAt, Applied: true, ReservationsHeld: true, ReportedState: "running", ObservedState: "running"}}
}

func TestDamageStartupJournal(t *testing.T) {
	r := damageStopFixture(t)
	a := damageStartupAck(r)
	open, root := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("journal sent request") }))
	c := open()
	defer c.Close()
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	bad := a
	bad.Observation.Applied = false
	if c.saveDamageStartupLocked(r, bad) == nil {
		t.Fatal("unapplied")
	}
	bad = a
	bad.ResultSHA256 = r.Status.CommandSHA256
	if c.saveDamageStartupLocked(r, bad) == nil {
		t.Fatal("command digest accepted as result")
	}
	fault := errors.New("sync interrupted")
	for _, file := range []bool{true, false} {
		func() {
			saved := journalSyncHook
			defer func() { journalSyncHook = saved }()
			wrote := false
			journalSyncHook = func(f *os.File) error {
				info, err := f.Stat()
				if err != nil {
					return err
				}
				if !info.IsDir() {
					wrote = true
				}
				if wrote && info.IsDir() != file {
					return fault
				}
				return nil
			}
			if e := c.saveDamageStartupLocked(r, a); !errors.Is(e, fault) {
				t.Fatal("missed barrier", file, e)
			}
		}()
		records, e := c.readDamageStartupsLocked()
		if e != nil || len(records) != 0 && file || len(records) != 1 && !file {
			t.Fatal("interrupted startup", file, e)
		}
	}
	if e := c.saveDamageStartupLocked(r, a); e != nil {
		t.Fatal("retry", e)
	}
	changed := r
	changed.Runtime.PID++
	if !changed.ValidFor(changed.Command) || c.saveDamageStartupLocked(changed, a) == nil || c.saveDamageStartupLocked(changed, damageStartupAck(changed)) == nil {
		t.Fatal("replacement")
	}
	dir := filepath.Join(root, damageStartupJournal)
	name := filepath.Join(dir, r.Status.OperationID+"."+a.ResultSHA256+".json")
	data, e := os.ReadFile(name)
	want, _ := json.Marshal(r)
	if e != nil || !bytes.Equal(data, want) {
		t.Fatal("lost original", e)
	}
	if e = os.Symlink(name, filepath.Join(dir, strings.Repeat("3", 32)+".json")); e != nil {
		t.Fatal(e)
	}
	if records, e := c.readDamageStartupsLocked(); e == nil || records != nil {
		t.Fatal("unsafe inventory")
	}
}

func TestDamageStartupReceipt(t *testing.T) {
	r := damageStopFixture(t)
	h := r.SHA256()
	var calls atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var in map[string]string
		if q.Method != "POST" || q.URL.Path != "/v1/nodes/checkpoints/damage-startup-receipt" || json.NewDecoder(q.Body).Decode(&in) != nil || len(in) != 2 || in["operation_id"] != r.Status.OperationID || in["result_sha256"] != h {
			t.Error("unexpected startup request")
			w.WriteHeader(400)
			return
		}
		a := damageStartupAck(r)
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(404)
			return
		case 2:
			w.WriteHeader(409)
			return
		case 3:
			a.ResultSHA256 = r.Status.CommandSHA256
		case 4:
			a.Observation.Applied = false
		case 5:
			a.Observation.ReservationsHeld = false
		}
		json.NewEncoder(w).Encode(map[string]any{"receipt": a})
	}))
	for i := 1; i <= 7; i++ {
		func() {
			c := open()
			defer c.Close()
			err := c.confirmDamageStartup(t.Context(), r)
			if int(calls.Load()) != i || (err == nil) != (i >= 6) {
				t.Fatal(i, err)
			}
			c.lifecycleMu.Lock()
			defer c.lifecycleMu.Unlock()
			records, e := c.readDamageStartupsLocked()
			if e != nil || i < 6 && len(records) != 0 || i >= 6 && (len(records) != 1 || records[r.Status.OperationID].SHA256() != h) {
				t.Fatal("startup inventory", i, e)
			}
		}()
	}
}

func TestDamageStartupSubmission(t *testing.T) {
	r := damageStopFixture(t)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var posts, lookups atomic.Int32
	open, root := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/v1/nodes/checkpoints/damage-startup":
			got, e := io.ReadAll(q.Body)
			if e != nil || !bytes.Equal(got, raw) {
				t.Error("changed startup")
				w.WriteHeader(400)
				return
			}
			h := r.SHA256()
			switch posts.Add(1) {
			case 1:
				w.WriteHeader(503)
				return
			case 2:
				h = r.Status.CommandSHA256
			}
			json.NewEncoder(w).Encode(map[string]any{"result_sha256": h, "replay": true})
		case "/v1/nodes/checkpoints/damage-startup-receipt":
			if lookups.Add(1) == 1 {
				w.WriteHeader(409)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"receipt": damageStartupAck(r)})
		default:
			t.Error("unexpected route", q.URL.Path)
		}
	}))
	name := filepath.Join(root, damageStartupOutbox, "outgoing-"+r.Status.OperationID+"."+r.SHA256()+".json")
	func() {
		c := open()
		defer c.Close()
		if err := c.retryDamageStartup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := c.queueDamageStartupLocked(r); err != nil {
			t.Fatal(err)
		}
		other := r
		other.Runtime.PID++
		if other.SHA256() == "" || c.queueDamageStartupLocked(other) == nil || posts.Load() != 0 {
			t.Fatal("changed startup")
		}
		if accepted, e := c.readDamageStartupsLocked(); e != nil || len(accepted) != 0 {
			t.Fatal("outgoing owner accepted", e)
		}
	}()
	for i := 1; i <= 5; i++ {
		func() {
			c := open()
			defer c.Close()
			e := c.retryDamageStartup(t.Context())
			if (e == nil) != (i >= 4) || int(posts.Load()) != min(i, 4) || int(lookups.Load()) != min(max(i-2, 0), 2) {
				t.Fatal(i, e, posts.Load(), lookups.Load())
			}
			accepted, e := c.readDamageStartupsLocked()
			if e != nil || i < 4 && len(accepted) != 0 || i >= 4 && accepted[r.Status.OperationID].SHA256() != r.SHA256() {
				t.Fatal("wrong acceptance", i, e)
			}
			if got, e := os.ReadFile(name); e != nil || !bytes.Equal(got, raw) {
				t.Fatal("lost startup", e)
			}
		}()
	}
	if err := os.WriteFile(name, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	c := open()
	defer c.Close()
	if c.retryDamageStartup(t.Context()) == nil || posts.Load() != 4 {
		t.Fatal("accepted noncanonical record")
	}
}

func TestDamageStartupDiscovery(t *testing.T) {
	r := damageStopFixture(t)
	q := hostruntime.DamageStartupRef{OperationID: r.Status.OperationID, CommandSHA256: r.Status.CommandSHA256}
	var requests atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var in map[string]string
		if req.URL.Path != "/v1/nodes/checkpoints/damage-startup-next" || json.NewDecoder(req.Body).Decode(&in) != nil || len(in) != 1 {
			t.Error("unexpected route")
			w.WriteHeader(400)
			return
		}
		n := requests.Add(1)
		if n == 1 {
			w.WriteHeader(404)
			return
		}
		if n == 2 {
			json.NewEncoder(w).Encode(map[string]any{"attempt": hostruntime.DamageStartupRef{OperationID: q.OperationID}})
			return
		}
		if n == 4 || n == 6 {
			if in["after"] != q.OperationID {
				t.Error("failed owner blocked cursor")
			}
			json.NewEncoder(w).Encode(map[string]any{"attempt": nil})
			return
		}
		if in["after"] != "" {
			t.Error("cursor failed to wrap")
		}
		json.NewEncoder(w).Encode(map[string]any{"attempt": q})
	}))
	calls := 0
	helper := func(ctx context.Context, socket, node string, ref hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error) {
		calls++
		if socket != "fixture" || !ref.Matches(r, node) || ref != q {
			t.Fatal("lookup binding")
		}
		if calls == 1 {
			return hostruntime.CheckpointDamageRecoveryResult{}, hostruntime.ErrRecoveryRequired
		}
		if calls == 2 {
			wrong := r
			wrong.Status.CommandSHA256 = r.Command.MachineCommandSHA256
			return wrong, nil
		}
		return r, nil
	}
	func() {
		c := open()
		defer c.Close()
		c.cfg.HelperSocket = "fixture"
		c.SetRuntimeDamageStartup(helper)
		for i, want := range []int{0, 0, 1, 1, 2, 2, 3} {
			e := c.recoverDamageStartup(t.Context())
			if (e != nil) != (i == 1 || i == 2 || i == 4) || calls != want {
				t.Fatal(i, e, calls)
			}
			records, e := c.readStartupInventoryLocked(damageStartupOutbox)
			if e != nil || i < 6 && len(records) > 0 || i == 6 && records[q.OperationID].SHA256() != r.SHA256() {
				t.Fatal("invalid outgoing inventory", i, e)
			}
		}
	}()
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "fixture"
	c.SetRuntimeDamageStartup(helper)
	if err := c.recoverDamageStartup(t.Context()); err != nil || calls != 3 || requests.Load() != 8 {
		t.Fatal("repeated handoff", err, calls)
	}
	if records, err := c.readDamageStartupsLocked(); err != nil || len(records) != 0 {
		t.Fatal("implicitly accepted startup", err)
	}
}

func TestDamageStopReplayProofChangedDuringRequest(t *testing.T) {
	r := damageStopFixture(t)
	source := r.Command.Candidate.Fence.Command.Resume().Manifest.Source
	stop := strings.Repeat("de", 16)
	end := r.CompletedAt.Add(time.Second)
	v := r.Status
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	v.Shutdown = damageStopShutdown(v, stop)
	s := stopState{Version: 2, RecoveryResultSHA256: r.SHA256(), OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, StopOperationID: stop, Status: &v}
	other := v
	later := end.Add(time.Nanosecond)
	other.StoppedAt = &later
	changed := s
	changed.Status = &other
	replacement, err := json.Marshal(changed)
	if err != nil || !validDamageStopState(changed, r, stop) {
		t.Fatal("invalid alternate proof", err)
	}
	for _, stage := range []string{"observe", "stopped"} {
		for _, mode := range []string{"changed", "missing", "damaged"} {
			t.Run(stage+"/"+mode, func(t *testing.T) {
				var path atomic.Value
				var completions atomic.Int32
				want := replacement
				if mode == "damaged" {
					want = []byte("{")
				}
				open, root := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
					if q.URL.Path == "/v1/nodes/commands/"+stage {
						name := path.Load().(string)
						var err error
						if mode == "missing" {
							err = os.Remove(name)
						} else {
							err = os.WriteFile(name, want, 0600)
						}
						if err != nil {
							t.Error(err)
							return
						}
					}
					switch q.URL.Path {
					case "/v1/nodes/commands/observe":
						a := machines.ObservationReceipt{ReportKey: stop, OperationID: v.OperationID, CommandSHA: v.CommandSHA256, NodeID: source.NodeID, MachineID: source.MachineID, ReceivedAt: end, Applied: true, ReservationsHeld: true, ReportedState: "stopped", ObservedState: "stopped"}
						json.NewEncoder(w).Encode(map[string]any{"receipt": a})
					case "/v1/nodes/commands/stopped":
						completions.Add(1)
						a := machines.StopCompletion{MachineID: source.MachineID, NodeID: source.NodeID, OperationID: stop, CreateOperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedState: "stopped", ReservationsHeld: true, ComputeReleased: true, CompletedAt: end}
						json.NewEncoder(w).Encode(map[string]any{"receipt": a})
					default:
						t.Error("unexpected route", q.URL.Path)
					}
				}))
				name := filepath.Join(root, "runtime-stops", v.OperationID+".json")
				path.Store(name)
				c := open()
				defer c.Close()
				c.lifecycleMu.Lock()
				defer c.lifecycleMu.Unlock()
				if err := c.saveDamageStartupLocked(r, damageStartupAck(r)); err != nil {
					t.Fatal(err)
				}
				if err := c.saveStop(s); err != nil {
					t.Fatal(err)
				}
				if err := c.flushDamageStopLocked(t.Context(), r, stop); err == nil {
					t.Fatal("accepted changed stop proof")
				}
				if stage == "observe" && completions.Load() != 0 || stage == "stopped" && completions.Load() != 1 {
					t.Fatal("unexpected completion count", completions.Load())
				}
				got, err := os.ReadFile(name)
				if mode == "missing" {
					if !os.IsNotExist(err) {
						t.Fatal("missing proof replaced", err)
					}
				} else if err != nil || !bytes.Equal(got, want) {
					t.Fatal("changed proof overwritten", err)
				}
			})
		}
	}
}
