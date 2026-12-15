package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stopRuntimeFake struct {
	runtimeFake
	stopErr                error
	calls                  int
	original, hash, stopID string
	owned                  hostruntime.PersistentStatus
}

func (f *stopRuntimeFake) Inspect(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.inspected = id
	return f.owned, nil
}
func (f *stopRuntimeFake) Stop(_ context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.calls++
	f.original = id
	f.hash = f.owned.CommandSHA256
	return f.owned, nil
}
func (f *stopRuntimeFake) StopAuthorized(ctx context.Context, id, hash, stopID string) (hostruntime.PersistentStatus, error) {
	f.stopID = stopID
	result, e := f.Stop(ctx, id)
	if hash != f.owned.CommandSHA256 {
		return hostruntime.PersistentStatus{}, hostruntime.ErrProfileConflict
	}
	if f.stopErr != nil {
		return result, f.stopErr
	}
	return result, e
}
func TestRuntimeAuthorizedStopChecksAuthorityBeforeManager(t *testing.T) {
	for _, reason := range []string{"valid", "source-timeout", "other-timeout", "same-text", "start-grant", "wrong-stop", "wrong-command", "wrong-node", "expired", "malformed", "unknown-field", "ownership", "wrong-evidence-stop"} {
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
			stopID := strings.Repeat("d", 32)
			now := time.Now().UTC()
			if reason == "expired" {
				now = now.Add(-2 * time.Minute)
			}
			hash := c.SHA256()
			if reason == "wrong-command" {
				hash = strings.Repeat("f", 64)
			}
			grant, e := signer.SignStop(hash, c.NodeID, c.NodeGeneration, c.OperationID, stopID, now)
			if e != nil {
				t.Fatal(e)
			}
			if reason == "start-grant" {
				grant, e = signer.Sign(hash, c.NodeID, c.NodeGeneration, c.OperationID, now)
				if e != nil {
					t.Fatal(e)
				}
			}
			if reason == "wrong-stop" {
				stopID = strings.Repeat("e", 32)
			}
			if reason == "malformed" {
				stopID = "../foreign"
			}
			stoppedAt := time.Now().UTC()
			f := &stopRuntimeFake{owned: hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64), State: "stopped", StartedAt: stoppedAt.Add(-time.Minute), StoppedAt: &stoppedAt, Evidence: hostruntime.Evidence{CleanupVerified: true}}}
			if reason == "wrong-evidence-stop" {
				f.owned = stopEvidenceFixture(f.owned, strings.Repeat("e", 32))
				if !f.owned.ValidObservation() {
					t.Fatal("invalid mismatched-stop fixture")
				}
			}
			if reason == "ownership" {
				f.owned.CommandSHA256 = strings.Repeat("9", 64)
			}
			node := "node-a"
			if reason == "wrong-node" {
				node = "node-b"
			}
			h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: node, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Fatal("stop must not inspect current artifacts")
				return hostruntime.GenerationObservation{}, nil
			}}
			body, _ := json.Marshal(RuntimeStopRequest{Command: c, Grant: grant, StopOperationID: stopID})
			if reason == "unknown-field" {
				body = append(body[:len(body)-1], []byte(",\"extra\":true}")...)
			}
			req := httptest.NewRequest("POST", "/v1/linux-runtime/authorized-stop", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			var diagnostic bytes.Buffer
			if reason == "source-timeout" || reason == "other-timeout" || reason == "same-text" {
				switch reason {
				case "source-timeout":
					f.stopErr = errors.Join(errors.New("private source path"), hostruntime.ErrPersistentSourceTimeout)
				case "other-timeout":
					f.stopErr = context.DeadlineExceeded
				case "same-text":
					f.stopErr = errors.New(hostruntime.ErrPersistentSourceTimeout.Error())
				}
				old := log.Writer()
				log.SetOutput(&diagnostic)
				defer log.SetOutput(old)
			}
			h.ServeHTTP(w, req)
			if f.stopErr != nil {
				if w.Code != 409 || w.Body.String() != "stop unavailable; inspect owned journal\n" || f.calls != 1 {
					t.Fatal("stop refusal changed")
				}
				if reason == "source-timeout" {
					if !strings.HasSuffix(diagnostic.String(), "runtime_stop stage=source_verification outcome=deadline\n") ||
						strings.Contains(diagnostic.String(), "private source path") || strings.Contains(diagnostic.String(), c.OperationID) {
						t.Fatal("missing or unsafe deadline diagnostic")
					}
				} else if diagnostic.Len() != 0 {
					t.Fatal("misclassified stop error")
				}
				return
			}
			if reason == "valid" {
				if w.Code != 200 || f.calls != 1 || f.original != c.OperationID || f.hash != c.SHA256() || f.stopID != stopID {
					t.Fatal(w.Code, w.Body.String(), f)
				}
			} else if reason == "wrong-evidence-stop" {
				if w.Code != 409 || f.calls != 1 {
					t.Fatal("mismatched stop evidence accepted", w.Code, f.calls)
				}
			} else if w.Code == 200 || f.calls != 0 {
				t.Fatal("invalid authority reached manager", w.Code, w.Body.String(), f.calls)
			}
		})
	}
}

func stopEvidenceFixture(s hostruntime.PersistentStatus, stopID string) hostruntime.PersistentStatus {
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	s.GuestBootID = boot
	s.Evidence = hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CleanupVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}
	s.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: s.OperationID, StartCommandSHA256: s.CommandSHA256, GuestBootID: boot, ProcessExited: true, Outcome: "forced_termination", Forced: true}
	return s
}

// After process exit the manager can return the original, still matching
// running status alongside an inspection error. It is not proof of ownership.
type postExitStopFake struct {
	stopRuntimeFake
	inspections int
	deadline    time.Time
}

func (f *postExitStopFake) Inspect(ctx context.Context, id string) (hostruntime.PersistentStatus, error) {
	f.inspections++
	f.inspected = id
	f.deadline, _ = ctx.Deadline()
	if f.calls > 0 {
		return f.owned, hostruntime.ErrRecoveryRequired
	}
	return f.owned, nil
}

func TestRuntimeAuthorizedStopRetryAfterExitRequiresLiveInspection(t *testing.T) {
	c := runtimeCreateCommand(t, runtimeObservation())
	signer := sec15Signer(t)
	stopID := strings.Repeat("d", 32)
	now := time.Now().UTC()
	running := stopEvidenceFixture(hostruntime.PersistentStatus{
		Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic",
		OperationID: c.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("a", 64),
		State: "running", StartedAt: now.Add(-time.Minute),
	}, stopID)
	running.Shutdown = nil
	running.Evidence.CleanupVerified = false
	if !running.ValidObservation() {
		t.Fatal("invalid running fixture")
	}
	f := &postExitStopFake{}
	f.owned = running
	f.stopErr = hostruntime.ErrPersistentSourceTimeout
	h := runtimeHandler{manager: f, trust: RuntimeTrust{NodeID: c.NodeID, PublicKey: signer.PublicKey()}}
	post := func(issued time.Time, code int, refusal string, inspections int) {
		t.Helper()
		grant, err := signer.SignStop(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, stopID, issued)
		if err != nil {
			t.Fatal(err)
		}
		w := sec15Post(&h, "/v1/linux-runtime/authorized-stop", RuntimeStopRequest{Command: c, Grant: grant, StopOperationID: stopID})
		if w.Code != code || w.Body.String() != refusal+"\n" || f.inspections != inspections || f.inspected != c.OperationID || f.calls != 1 || f.stopID != stopID {
			t.Fatalf("status=%d body=%q inspections=%d stops=%d", w.Code, w.Body.String(), f.inspections, f.calls)
		}
		if code != 403 && !f.deadline.Equal(grant.Payload.ExpiresAt) {
			t.Fatal("inspection did not use this grant's deadline")
		}
	}
	post(now.Add(-time.Second), 409, "stop unavailable; inspect owned journal", 1)
	// Expired authority must not reach Inspect. A fresh grant permits
	// inspection but cannot turn stale identity into another stop call.
	f.stopErr = nil
	post(now.Add(-2*executiongrant.MaxLifetime), 403, "invalid stop authority", 1)
	post(now, 409, "runtime ownership unavailable", 2)
}
