//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrdinaryCleanupActualUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership fixture")
	}
	c := largeOrdinaryCleanupHelperCommand(t)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	uid := uint32(os.Getuid())
	socket := filepath.Join(t.TempDir(), "helper.sock")
	cfg := Config{SocketPath: socket, AllowedUID: &uid, SocketGID: uint32(os.Getgid()), HistoricalRecovery: &hostruntime.RetainedRecoveryBinding{NodeGenerationSHA256: c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256}}
	fake := &ordinaryCleanupHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: cfg.HistoricalRecovery.NodeGenerationSHA256}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveWithOperations(ctx, cfg, nil, nil, nil, nil, nil, handler) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if info, err := os.Stat(socket); err == nil && info.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket startup timeout")
		}
		time.Sleep(time.Millisecond)
	}
	now := time.Now().UTC()
	q := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
	grant, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256(), c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	progress, err := InspectOrdinaryResumeCleanup(ctx, socket, c)
	if err != nil || !progress.ValidFor(c) || progress.ExecutionPresent {
		t.Fatal("unix progress", err)
	}
	p, err := PrepareOrdinaryResumeCleanup(ctx, socket, q, grant)
	if err != nil {
		t.Fatal("unix prepare", err)
	}
	e := hostruntime.OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
	grant, err = signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupScope, e.SHA256(), c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ExecuteOrdinaryResumeCleanup(ctx, socket, e, grant)
	if err != nil {
		t.Fatal("unix execute", err)
	}
	replay, found, err := LookupOrdinaryResumeCleanup(ctx, socket, c)
	if err != nil || !found || replay.SHA256() != r.SHA256() {
		t.Fatal("unix lookup", found, err)
	}
	// A prepare grant cannot authorize mutation even for the same valid execution.
	bad, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeCleanupPrepareScope, e.SHA256(), c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ExecuteOrdinaryResumeCleanup(ctx, socket, e, bad); err == nil {
		t.Fatal("cross-scope mutation accepted")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("socket shutdown timeout")
	}
}

func TestOrdinaryCleanupUnixResponseEnvelopeBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	for _, tc := range []struct {
		name, path string
		size       int
		accept     bool
	}{
		{"cleanup-large", checkpointPrefix + "ordinary-resume-cleanup-lookup", 128 << 10, true},
		{"old-route-unchanged", checkpointPrefix + "ordinary-resume-disposal-lookup", 128 << 10, false},
		{"cleanup-over-bound", checkpointPrefix + "ordinary-resume-cleanup-lookup", 1 << 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "helper.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]string{"padding": strings.Repeat("x", tc.size)})
			}))
			server.Listener.Close()
			server.Listener = listener
			server.Start()
			defer server.Close()
			var out map[string]string
			err = helperRequest(context.Background(), socket, 0, 3*time.Second, "POST", tc.path, nil, &out)
			if tc.accept {
				if err != nil || len(out["padding"]) != tc.size {
					t.Fatal("bounded larger response", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "exceeds bound") {
				t.Fatal("response limit not enforced", err)
			}
		})
	}
}
