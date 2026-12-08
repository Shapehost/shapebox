//go:build linux

package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOrdinaryRecoveryActualUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership fixture")
	}
	c := ordinaryHelperCommand()
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	uid := uint32(os.Getuid())
	socket := filepath.Join(t.TempDir(), "helper.sock")
	cfg := Config{SocketPath: socket, AllowedUID: &uid, SocketGID: uint32(os.Getgid()), HistoricalRecovery: &hostruntime.RetainedRecoveryBinding{NodeGenerationSHA256: c.Resume.Identity.NodeGenerationSHA256}}
	fake := &ordinaryHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: cfg.HistoricalRecovery.NodeGenerationSHA256}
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
	q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
	grant, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryPrepareScope, q.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	p, err := PrepareOrdinaryResumeRecovery(ctx, socket, q, grant)
	if err != nil {
		t.Fatal("unix prepare", err)
	}
	e := hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
	grant, err = signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryScope, e.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ExecuteOrdinaryResumeRecovery(ctx, socket, e, grant)
	if err != nil {
		t.Fatal("unix execute", err)
	}
	replay, found, err := LookupOrdinaryResumeRecovery(ctx, socket, c)
	if err != nil || !found || replay.SHA256() != r.SHA256() {
		t.Fatal("unix lookup", found, err)
	}
	// A prepare grant cannot authorize mutation even for the same valid execution.
	bad, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryPrepareScope, e.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ExecuteOrdinaryResumeRecovery(ctx, socket, e, bad); err == nil {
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
