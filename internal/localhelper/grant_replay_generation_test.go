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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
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
	managers := map[string]func() persistentRuntime{
		"start": func() persistentRuntime { return &runtimeFake{} },
		"exec":  func() persistentRuntime { return &execRuntimeFake{} },
		"file":  func() persistentRuntime { return &fileRuntimeFake{} },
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
			if w := sec15Post(helper(next, rebooted), route.path, replay.body); w.Code != 409 || !strings.Contains(w.Body.String(), "runtime generation changed") || replay.calls() != 0 {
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
