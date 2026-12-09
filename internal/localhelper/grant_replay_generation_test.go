package localhelper

// SEC-15: a consumed grant replayed to a helper that restarted on a different
// host generation (host reboot, helper or artifact upgrade). The grant binds
// node_generation_sha256; the start, exec and file routes compare it with the
// helper's own current observation and refuse before any manager call. A
// replay to the same generation reaches the manager, whose root-owned journal
// answers it without re-running the action (internal/hostruntime
// grant_replay_restart_linux_test.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// rebootedObservation is the same host after a reboot: a new boot id, so a
// new generation digest.
func rebootedObservation(t *testing.T) hostruntime.GenerationObservation {
	t.Helper()
	o := runtimeObservation()
	o.Generation.BootID = "fedcba98-7654-3210-fedc-ba9876543210"
	raw, e := json.Marshal(o.Generation)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(raw)
	o.SHA256 = hex.EncodeToString(sum[:])
	if !o.Valid() || o.SHA256 == runtimeObservation().SHA256 {
		t.Fatal("invalid rebooted generation fixture")
	}
	return o
}

func sec15Signer(t *testing.T) *executiongrant.Signer {
	t.Helper()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func sec15Post(h *runtimeHandler, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

type sec15RetireFake struct {
	runtimeFake
	calls int
}

func (f *sec15RetireFake) RetireExec(_ context.Context, c guestexec.RetirementCommand, _ executiongrant.Grant, _ string) (guestexec.RetirementReceipt, error) {
	f.calls++
	hash, _ := c.SHA256()
	return guestexec.RetirementReceipt{RetiredCount: c.RetiredBefore + uint64(len(c.Entries)), Version: 1, RetirementID: c.RetirementID, CommandSHA256: hash, OwnerOperationID: c.OwnerOperationID, Sequence: c.Sequence, RejectThroughUnix: c.RejectThroughUnix, CompletedAt: time.Now().UTC()}, nil
}

type sec15Route struct {
	path  string
	body  any
	calls func() int
}

func TestSEC15ConsumedGrantReplayToDifferentHelperGeneration(t *testing.T) {
	observed := runtimeObservation()
	rebooted := rebootedObservation(t)
	s := sec15Signer(t)
	now := time.Now().UTC()
	cases := map[string]func(persistentRuntime) sec15Route{}
	cases["start"] = func(m persistentRuntime) sec15Route {
		a, _ := json.Marshal(observed.Generation.Artifacts)
		c := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: observed.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
		g, e := s.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*runtimeFake)
		return sec15Route{"/v1/linux-runtime/start", RuntimeStartRequest{Command: c, Grant: g}, func() int { return f.starts }}
	}
	cases["exec"] = func(m persistentRuntime) sec15Route {
		c := guestexec.Command{Version: 1, ExecID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "rm", "-rf", "/data"}, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		hash, _ := c.SHA256()
		g, e := s.SignExec(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*execRuntimeFake)
		return sec15Route{"/v1/linux-runtime/exec", RuntimeExecRequest{Command: c, Grant: g}, func() int { return f.calls }}
	}
	cases["file"] = func(m persistentRuntime) sec15Route {
		data := []byte("overwrite")
		c := guestfile.Command{Version: 1, FileID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionPut, Name: "sample", Data: data, Size: len(data), ContentSHA256: guestfile.ContentHash(data), TimeoutMS: 1000, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		hash, _ := c.SHA256()
		g, e := s.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*fileRuntimeFake)
		return sec15Route{"/v1/linux-runtime/file", RuntimeFileRequest{Command: c, Grant: g}, func() int { return f.calls }}
	}
	// Part 2: exec-job observe and cancel, exec retirement, PTY and snapshot
	// create. Desktop, preview, file-stream and publication-restore check the
	// generation in their own route tests ("generation" scenarios).
	for _, action := range []string{guestexecjob.ActionObserve, guestexecjob.ActionCancel} {
		cases["exec-job-"+action] = func(m persistentRuntime) sec15Route {
			c := guestexecjob.Command{Kind: guestexecjob.Kind, Version: 1, JobID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/busybox", "echo", "x"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 120000, TailBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			hash, _ := c.SHA256()
			g, e := s.SignExecJob(executiongrant.ExecJobScope(action), hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, now)
			if e != nil {
				t.Fatal(e)
			}
			f := m.(*execJobRuntimeFake)
			return sec15Route{"/v1/linux-runtime/exec-job", RuntimeExecJobRequest{Action: action, Command: c, Grant: g}, func() int { return f.calls }}
		}
	}
	cases["exec-retirement"] = func(m persistentRuntime) sec15Route {
		window := now.Add(-2 * time.Hour)
		entry := guestexec.RetirementEntry{ExecID: strings.Repeat("1", 32), CommandSHA256: strings.Repeat("2", 64), StartOperationID: strings.Repeat("5", 32), RequestWindowUnix: window.Unix(), ExpiresAt: window.Add(5 * time.Minute), ResultSHA256: strings.Repeat("3", 64), Status: "completed"}
		c := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("4", 32), OwnerOperationID: strings.Repeat("5", 32), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, Sequence: 1, RejectThroughUnix: now.Add(-31 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
		hash, e := c.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		g, e := s.SignExecRetirement(hash, c.NodeID, c.NodeGenerationSHA256, c.OwnerOperationID, c.RetirementID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*sec15RetireFake)
		return sec15Route{"/v1/linux-runtime/exec-retirement", RuntimeExecRetirementRequest{Command: c, Grant: g}, func() int { return f.calls }}
	}
	cases["pty"] = func(m persistentRuntime) sec15Route {
		id := guestpty.Identity{SessionID: strings.Repeat("1", 32), OpenID: strings.Repeat("2", 32), ProjectID: strings.Repeat("3", 32), MachineID: strings.Repeat("4", 32), AssignmentID: strings.Repeat("5", 32), StartOperationID: strings.Repeat("6", 32), StartCommandSHA256: strings.Repeat("7", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("a", 32)}
		q := guestpty.Request{Version: 1, Op: "input", Identity: id, WriterLease: strings.Repeat("b", 32), Sequence: 1, Data: []byte("rm -rf /data\n")}
		hash, _ := q.SHA256()
		g, e := s.SignPTY(hash, id.NodeID, id.NodeGenerationSHA256, id.StartOperationID, id.SessionID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*ptyRuntimeFake)
		return sec15Route{"/v1/linux-runtime/pty", RuntimePTYRequest{Request: q, Grant: g}, func() int { return f.calls }}
	}
	cases["snapshot-create"] = func(m persistentRuntime) sec15Route {
		c := snapshotFixtureCommand(observed)
		c.IssuedAt = now // every build replays the same command
		g, e := s.SignSnapshot(executiongrant.SnapshotCreateScope, c.SHA256(), c.SourceNodeID, c.SourceNodeGenerationSHA256, c.OperationID, now)
		if e != nil {
			t.Fatal(e)
		}
		f := m.(*snapshotRuntimeFake)
		manifest := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("b", 64)}, CreatedAt: c.IssuedAt.Add(time.Millisecond)}
		f.result = hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: "ready", Manifest: &manifest, ManifestSHA256: manifest.SHA256()}
		return sec15Route{"/v1/linux-runtime/snapshot", RuntimeSnapshotRequest{Command: c, Grant: g}, func() int { return f.calls }}
	}
	managers := map[string]func() persistentRuntime{
		"start":            func() persistentRuntime { return &runtimeFake{} },
		"exec":             func() persistentRuntime { return &execRuntimeFake{} },
		"file":             func() persistentRuntime { return &fileRuntimeFake{} },
		"exec-job-observe": func() persistentRuntime { return &execJobRuntimeFake{} },
		"exec-job-cancel":  func() persistentRuntime { return &execJobRuntimeFake{} },
		"exec-retirement":  func() persistentRuntime { return &sec15RetireFake{} },
		"pty":              func() persistentRuntime { return &ptyRuntimeFake{} },
		"snapshot-create":  func() persistentRuntime { return &snapshotRuntimeFake{} },
	}
	for kind, build := range cases {
		t.Run(kind, func(t *testing.T) {
			helper := func(m persistentRuntime, g hostruntime.GenerationObservation) *runtimeHandler {
				return &runtimeHandler{manager: m, trust: RuntimeTrust{NodeID: "node-a", PublicKey: s.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
			}
			first := managers[kind]()
			route := build(first)
			if w := sec15Post(helper(first, observed), route.path, route.body); w.Code != 200 || route.calls() != 1 {
				t.Fatal("consume", w.Code, w.Body.String(), route.calls())
			}
			// Restarted helper on a new generation: refused before the manager.
			next := managers[kind]()
			replay := build(next)
			replay.body = route.body
			if w := sec15Post(helper(next, rebooted), route.path, replay.body); w.Code != 409 || !strings.Contains(w.Body.String(), "generation changed") || replay.calls() != 0 {
				t.Fatal("replay to another generation", w.Code, w.Body.String(), replay.calls())
			}
			// Restarted helper on the same generation: the manager (journal) decides.
			same := managers[kind]()
			delegated := build(same)
			delegated.body = route.body
			if w := sec15Post(helper(same, observed), route.path, delegated.body); w.Code != 200 || delegated.calls() != 1 {
				t.Fatal("same-generation replay not delegated to the journal", w.Code, delegated.calls())
			}
		})
	}
}
