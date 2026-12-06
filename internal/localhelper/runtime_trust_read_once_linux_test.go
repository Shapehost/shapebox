//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/installer"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// OPS-05 K0 (design docs/design/authority-key-rotation.md §1.3, §3.3): the
// helper reads its runtime trust once, at start (server.go, Serve), and keeps
// it for its lifetime. A trust file changed on disk is not picked up until the
// helper restarts. Execution-key staging relies on this until K4 adds an
// explicit reload. TestHelperRuntimeTrustLoadedOnlyAtStart pins the source
// side: nothing else loads the trust or replaces it.
func TestHelperRuntimeTrustNotReloadedFromDisk(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected runtime trust and socket ownership require root")
	}
	root, e := os.MkdirTemp("/root", "runtime-trust-once-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	first, second := rotationSigner(t), rotationSigner(t)
	trustFile := filepath.Join(root, "runtime-trust.json")
	writeTrust := func(trust RuntimeTrust) {
		t.Helper()
		raw, _ := json.Marshal(trust)
		tmp := trustFile + ".new"
		if e := os.WriteFile(tmp, raw, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Rename(tmp, trustFile); e != nil {
			t.Fatal(e)
		}
	}
	writeTrust(RuntimeTrust{NodeID: "node-a", PublicKey: first.PublicKey()})

	// The helper server fixture, wired as Serve wires it: the trust is
	// loaded from the protected file once, before the socket opens.
	trust, e := loadRuntimeTrust(trustFile)
	if e != nil {
		t.Fatal(e)
	}
	g := runtimeObservation()
	fake := &runtimeFake{}
	h := &runtimeHandler{manager: fake, trust: trust, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
	uid := uint32(os.Getuid())
	cfg := Config{SocketPath: filepath.Join(root, "helper.sock"), AllowedUID: &uid, SocketGID: uint32(os.Getgid()), RuntimeTrustFile: trustFile}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveWithOperations(ctx, cfg, func(context.Context) (installer.Snapshot, error) { return installer.Snapshot{}, nil }, nil, nil, nil, nil, h)
	}()
	defer func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(3 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if st, e := os.Lstat(cfg.SocketPath); e == nil && st.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket startup timeout")
		}
		time.Sleep(time.Millisecond)
	}
	client := unixHTTP(cfg.SocketPath)
	a, _ := json.Marshal(g.Generation.Artifacts)
	operation := 0
	start := func(s *executiongrant.Signer) int {
		t.Helper()
		operation++
		op := strings.Repeat(string(rune('0'+operation)), 32)
		c := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: op, AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: g.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
		grant, e := s.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		body, _ := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
		r, e := client.Post("http://helper/v1/linux-runtime/start", "application/json", bytes.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		return r.StatusCode
	}

	if code := start(first); code != http.StatusOK || fake.starts != 1 {
		t.Fatal("grant under the loaded trust refused", code, fake.starts)
	}
	if code := start(second); code == http.StatusOK || fake.starts != 1 {
		t.Fatal("grant under an untrusted key accepted", code)
	}

	// Replace the trust on disk with a valid document for the second key.
	writeTrust(RuntimeTrust{NodeID: "node-a", PublicKey: second.PublicKey()})
	if now, e := loadRuntimeTrust(trustFile); e != nil || now.PublicKey != second.PublicKey() {
		t.Fatal("fixture: the replaced trust file must load as the second key", e)
	}
	if code := start(second); code == http.StatusOK || fake.starts != 1 {
		t.Fatal("trust file changed on disk was picked up without a restart", code)
	}
	if code := start(first); code != http.StatusOK || fake.starts != 2 {
		t.Fatal("the trust loaded at start was dropped after the file changed", code, fake.starts)
	}

	// Without the file at all the helper keeps serving from what it loaded.
	if e := os.Remove(trustFile); e != nil {
		t.Fatal(e)
	}
	if code := start(first); code != http.StatusOK || fake.starts != 3 {
		t.Fatal("a removed trust file changed the running helper", code, fake.starts)
	}
	if code := start(second); code == http.StatusOK || fake.starts != 3 {
		t.Fatal("a removed trust file let another key in", code)
	}
}
