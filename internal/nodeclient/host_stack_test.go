package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/machines"
)

func sanctionTestStack(t *testing.T, c *Client, g hostruntime.GenerationObservation) hoststack.Baseline {
	t.Helper()
	s, ok := hostruntime.HostStackOf(g.Generation)
	if !ok {
		t.Fatal("fixture stack")
	}
	b, e := hoststack.NewBaseline(s, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if e = hoststack.WriteBaseline(c.hostStackBaselinePath(), b, os.Getuid(), os.Getgid()); e != nil {
		t.Fatal(e)
	}
	return b
}

// editedObservation is a valid observation of g's host with edit applied
// (the observation digest is recomputed, as the helper would).
func editedObservation(g hostruntime.GenerationObservation, edit func(*hostruntime.HostGeneration)) hostruntime.GenerationObservation {
	edit(&g.Generation)
	b, _ := json.Marshal(g.Generation)
	h := sha256.Sum256(b)
	g.SHA256 = hex.EncodeToString(h[:])
	return g
}

func TestHostStackEvaluationAndResumeGate(t *testing.T) {
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected request", r.URL.Path)
		http.Error(w, "denied", 403)
	}))
	c := open()
	defer c.Close()
	gate := func() string {
		t.Helper()
		e := c.hostStackResumeGate()
		if e == nil {
			return ""
		}
		var refusal *hoststack.Refusal
		if !errors.As(e, &refusal) {
			t.Fatal("untyped gate refusal", e)
		}
		return refusal.Reason
	}
	g := testQualificationObservation()

	// Without automatic qualification the guard is not armed at all.
	if gate() != "" {
		t.Fatal("guard armed without automatic qualification")
	}
	c.cfg.AutoQualification = true
	// No baseline: nothing to compare with, nothing refused (fresh install,
	// REV_S3 upgrade before the first sanction).
	if gate() != "" {
		t.Fatal("unbaselined node refused before evaluation")
	}
	if s := c.evaluateHostStack(&g); s.State != hoststack.StateUnbaselined || gate() != "" {
		t.Fatal("unbaselined", s)
	}
	b := sanctionTestStack(t, c, g)
	// A restarted agent has not evaluated yet: an existing baseline refuses
	// until the first heartbeat proves the stack.
	c.hostStack.Store(nil)
	if gate() != hoststack.ReasonUnverified {
		t.Fatal("resume admitted before the first evaluation")
	}
	if s := c.evaluateHostStack(&g); s.State != hoststack.StateSanctioned || s.BaselineSHA256 != b.StackSHA256 || gate() != "" {
		t.Fatal("sanctioned", s)
	}
	// An out-of-band kernel or microcode change.
	changed := editedObservation(g, func(h *hostruntime.HostGeneration) {
		h.Kernel = "6.9.0 #2"
		h.CPUIdentitySHA256 = strings.Repeat("9", 64)
	})
	if !changed.Valid() {
		t.Fatal("fixture")
	}
	s := c.evaluateHostStack(&changed)
	if s.State != hoststack.StateChanged || !slices.Equal(s.ChangedFields, []string{hoststack.FieldCPU, hoststack.FieldKernel}) || gate() != hoststack.ReasonChanged {
		t.Fatal("changed", s)
	}
	// A failed or invalid generation probe (for example a replaced pinned
	// Firecracker binary) is unverified, never sanctioned.
	if s = c.evaluateHostStack(nil); s.State != hoststack.StateUnverified || gate() != hoststack.ReasonUnverified {
		t.Fatal("unobserved", s)
	}
	broken := editedObservation(g, func(h *hostruntime.HostGeneration) { h.Artifacts = nil })
	if s = c.evaluateHostStack(&broken); s.State != hoststack.StateUnverified {
		t.Fatal("generation without artifacts", s)
	}
	// Restoring the sanctioned stack clears the guard by itself.
	if s = c.evaluateHostStack(&g); s.State != hoststack.StateSanctioned || gate() != "" {
		t.Fatal("restored", s)
	}
	// An unsafe baseline arms the guard rather than disarming it.
	if e := os.Chmod(c.hostStackBaselinePath(), 0444); e != nil {
		t.Fatal(e)
	}
	if s = c.evaluateHostStack(&g); s.State != hoststack.StateUnverified || gate() != hoststack.ReasonUnverified {
		t.Fatal("unsafe baseline", s)
	}
	c.hostStack.Store(nil)
	if gate() != hoststack.ReasonUnverified {
		t.Fatal("unsafe baseline before evaluation")
	}
	if e := os.Remove(c.hostStackBaselinePath()); e != nil {
		t.Fatal(e)
	}
	if s = c.evaluateHostStack(&changed); s.State != hoststack.StateUnbaselined || gate() != "" {
		t.Fatal("removed baseline", s)
	}
	c.cfg.AutoQualification = false
	c.hostStack.Store(&hoststack.Status{Version: 1, State: hoststack.StateChanged})
	if gate() != "" {
		t.Fatal("guard armed without automatic qualification")
	}
}

// The guard holds a resume before any authority, helper call or prelaunch
// refusal probe: a probe would record the machine resume_refused, which a
// later restore of the sanctioned stack could not undo.
func TestHostStackRefusalHoldsResumeBeforeAuthorityAndProbe(t *testing.T) {
	for _, scenario := range []string{"changed", "unverified", "sanctioned", "cp_refused"} {
		t.Run(scenario, func(t *testing.T) {
			command, _ := checkpointLifecycleFixture(t)
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			requests := map[string]int{}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests[r.URL.Path]++
				mu.Unlock()
				if r.URL.Path != "/v1/nodes/checkpoints/resume-authorize" || scenario == "cp_refused" {
					http.Error(w, `{"error":"conflict"}`, 409)
					return
				}
				now := time.Now().UTC()
				grant, e := signer.SignCheckpoint(executiongrant.CheckpointResumeScope, command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, now.Add(30*time.Second))
				if e != nil {
					t.Error(e)
				}
				json.NewEncoder(w).Encode(map[string]any{"grant": grant})
			}))
			c := open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			c.cfg.AutoQualification = true
			g := testQualificationObservation()
			sanctionTestStack(t, c, g)
			switch scenario {
			case "changed":
				changed := editedObservation(g, func(h *hostruntime.HostGeneration) { h.Kernel = "6.9.0 #2" })
				c.evaluateHostStack(&changed)
			case "unverified":
				c.evaluateHostStack(nil)
			default:
				c.evaluateHostStack(&g)
			}
			lookups, helper, inspected, observed := 0, 0, 0, 0
			c.SetCheckpointRuntime(CheckpointRuntime{ResumeLookup: func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error) {
				lookups++
				return hostruntime.ResumeResult{}, false, nil
			}, Resume: func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.ResumeResult, error) {
				helper++
				return hostruntime.ResumeResult{}, errors.New("fixture helper")
			}})
			c.runtimeInspect = func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
				inspected++
				return hostruntime.PersistentStatus{}, errors.New("no runtime")
			}
			c.SetCheckpointRefusalObserver(func(context.Context, string, hostruntime.CheckpointResumeRefusalProbe, executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error) {
				observed++
				return hostruntime.CheckpointResumeRefusalResult{}, errors.New("fixture observer")
			})
			state, e := checkpointAssigned(machines.CheckpointOperation{ID: command.CheckpointResume.Manifest.CheckpointID, NodeID: command.NodeID, State: "resuming", ResumeCommand: &command})
			if e != nil {
				t.Fatal(e)
			}
			err = c.flushCheckpoint(context.Background(), state)
			if err == nil {
				t.Fatal("fixture resume completed")
			}
			var refusal *hoststack.Refusal
			mu.Lock()
			defer mu.Unlock()
			switch scenario {
			case "changed", "unverified":
				want := map[string]string{"changed": hoststack.ReasonChanged, "unverified": hoststack.ReasonUnverified}[scenario]
				if !errors.As(err, &refusal) || refusal.Reason != want {
					t.Fatal("untyped refusal", err)
				}
				// The helper's read-only lookup may run (an already launched
				// resume is adopted, not refused); nothing else does.
				if len(requests) != 0 || helper != 0 || inspected != 0 || observed != 0 || lookups != 1 {
					t.Fatal("refused resume reached authority, helper or probe", requests, helper, inspected, observed, lookups)
				}
				if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "command-inbox")); !os.IsNotExist(e) {
					t.Fatal("refused resume reserved an inbox entry", e)
				}
			case "sanctioned":
				if errors.As(err, &refusal) || requests["/v1/nodes/checkpoints/resume-authorize"] != 1 {
					t.Fatal("sanctioned stack refused", err, requests)
				}
			case "cp_refused":
				// Control: any other failed resume still runs the prelaunch
				// probe, so the skip above is specific to the guard.
				if errors.As(err, &refusal) || requests["/v1/nodes/checkpoints/resume-authorize"] != 1 || inspected != 1 || requests["/v1/nodes/checkpoints/refusal-probe"] != 1 {
					t.Fatal("ordinary refusal path changed", err, requests, inspected)
				}
			}
		})
	}
}

func TestHeartbeatReportsHostStack(t *testing.T) {
	var mu sync.Mutex
	var reported []json.RawMessage
	var c *Client
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/heartbeat" {
			http.Error(w, `{"error":"unavailable"}`, 503)
			return
		}
		var in struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		reported = append(reported, in.Capabilities["host_stack"])
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"id": c.state.NodeID, "sequence": in.Sequence, "state": "Validating", "linux_smoke_current": false})
	}))
	c = open()
	defer c.Close()
	c.cfg.HelperSocket = "/fixture"
	c.cfg.AutoQualification = true
	g := testQualificationObservation()
	probeErr := error(nil)
	c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, probeErr }, func(context.Context, string, string) (hostruntime.Receipt, error) {
		return hostruntime.Receipt{}, errors.New("no smoke in this test")
	})
	sanctionTestStack(t, c, g)
	beat := func() hoststack.Status {
		t.Helper()
		c.Heartbeat(context.Background()) // qualification afterwards is not under test
		mu.Lock()
		defer mu.Unlock()
		if len(reported) == 0 || reported[len(reported)-1] == nil {
			t.Fatal("host_stack not reported")
		}
		s, e := hoststack.ParseStatus(reported[len(reported)-1])
		if e != nil {
			t.Fatal("reported status invalid", e)
		}
		if local := c.hostStack.Load(); local == nil || local.State != s.State {
			t.Fatal("gate state differs from the reported state")
		}
		return s
	}
	if s := beat(); s.State != hoststack.StateSanctioned {
		t.Fatal(s)
	}
	g = editedObservation(g, func(h *hostruntime.HostGeneration) { h.Kernel = "6.9.0 #2" })
	if s := beat(); s.State != hoststack.StateChanged || !slices.Equal(s.ChangedFields, []string{hoststack.FieldKernel}) {
		t.Fatal(s)
	}
	probeErr = errors.New("pinned artifact verification failed")
	if s := beat(); s.State != hoststack.StateUnverified {
		t.Fatal(s)
	}
}

// A helper deadline leaves the heartbeat itself usable. Even if the helper
// returned its last valid observation alongside the error, it must not be
// advertised or used to start a smoke. Only a fresh observation restores it.
func TestHeartbeatGenerationDeadlineRecovery(t *testing.T) {
	for _, baseline := range []bool{false, true} {
		name := "unbaselined"
		if baseline {
			name = "sanctioned"
		}
		t.Run(name, func(t *testing.T) {
			f := newGenerationChangeFixture(t)
			c := f.open()
			defer c.Close()
			ctx := context.Background()
			if err := c.EnsureEnrolled(ctx); err != nil {
				t.Fatal(err)
			}
			stack, ok := hostruntime.HostStackOf(f.g1.Generation)
			if !ok {
				t.Fatal("invalid fixture stack")
			}
			baselineSHA := ""
			if baseline {
				baselineSHA = sanctionTestStack(t, c, f.g1).StackSHA256
			}
			probes := 0
			probe := c.generationProbe
			c.SetQualificationHelpers(func(ctx context.Context, socket string) (hostruntime.GenerationObservation, error) {
				probes++
				g, err := probe(ctx, socket)
				if probes == 2 {
					return g, context.DeadlineExceeded
				}
				return g, err
			}, c.qualificationSmoke)
			// A different boot produces a different generation under the same
			// host stack. A cached first observation cannot pass the third check.
			for i, g := range []hostruntime.GenerationObservation{f.g1, f.g1, f.g2} {
				g.RuntimeProfiles = []string{g.Generation.EffectiveRuntimeProfile().SHA256()}
				f.switchGeneration(g)
				err := c.Heartbeat(ctx)
				f.cp.mu.Lock()
				beat, challenges := f.cp.lastHeartbeat, f.cp.challenges
				f.cp.mu.Unlock()
				if probes != i+1 || beat.Sequence != int64(i+1) {
					t.Fatalf("heartbeat %d: probes=%d sequence=%d", i+1, probes, beat.Sequence)
				}
				caps := beat.Capabilities
				status, parseErr := hoststack.ParseStatus(caps["host_stack"])
				if parseErr != nil || status.BaselineSHA256 != baselineSHA || len(status.ChangedFields) != 0 {
					t.Fatalf("unexpected host stack: %+v, %v", status, parseErr)
				}
				wantState, wantCurrent := hoststack.StateUnbaselined, stack.SHA256()
				if baseline {
					wantState = hoststack.StateSanctioned
				}
				if i == 1 {
					if !HeartbeatAccepted(err) || !Retryable(err) || QualificationRecoveryRequired(err) {
						t.Fatalf("expected deferred heartbeat, got %v", err)
					}
					for _, key := range []string{"host_generation_sha256", "runtime_profiles", "runtime_profiles_generation_sha256"} {
						if _, exists := caps[key]; exists {
							t.Fatalf("deadline leaked %s", key)
						}
					}
					wantCurrent = ""
					if baseline {
						wantState = hoststack.StateUnverified
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					var profiles []string
					if json.Unmarshal(caps["runtime_profiles"], &profiles) != nil || !slices.Equal(profiles, g.RuntimeProfiles) ||
						string(caps["host_generation_sha256"]) != `"`+g.SHA256+`"` ||
						string(caps["runtime_profiles_generation_sha256"]) != `"`+g.SHA256+`"` {
						t.Fatal("missing or stale generation and profiles")
					}
				}
				if status.State != wantState || status.CurrentSHA256 != wantCurrent {
					t.Fatalf("heartbeat %d: unexpected status %+v", i+1, status)
				}
				gate := c.hostStackResumeGate()
				var refusal *hoststack.Refusal
				if wantState == hoststack.StateUnverified {
					if !errors.As(gate, &refusal) || refusal.Reason != hoststack.ReasonUnverified {
						t.Fatalf("unverified baseline did not block resume: %v", gate)
					}
				} else if gate != nil {
					t.Fatal(gate)
				}
				want := []int{1, 1, 2}[i]
				if smokes, _, results, _ := f.counts(); challenges != want || smokes != want || results != want {
					t.Fatalf("heartbeat %d: challenges=%d smokes=%d results=%d", i+1, challenges, smokes, results)
				}
			}
		})
	}
}
