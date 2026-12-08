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

func TestOrdinaryRecoveryRepairActualUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership fixture")
	}
	c := ordinaryRepairHelperCommand()
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	uid := uint32(os.Getuid())
	socket := filepath.Join(t.TempDir(), "helper.sock")
	cfg := Config{SocketPath: socket, AllowedUID: &uid, SocketGID: uint32(os.Getgid()), HistoricalRecovery: &hostruntime.RetainedRecoveryBinding{NodeGenerationSHA256: c.Command.Resume.Identity.NodeGenerationSHA256}}
	fake := &ordinaryRepairHelperFake{}
	handler := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Command.Resume.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, historicalGeneration: cfg.HistoricalRecovery.NodeGenerationSHA256}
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
	q := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}}
	grant, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256(), c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	p, err := PrepareOrdinaryResumeRecoveryRepair(ctx, socket, q, grant)
	if err != nil {
		t.Fatal("unix prepare", err)
	}
	e := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: c, Preparation: p}
	grant, err = signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryRepairScope, e.SHA256(), c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ExecuteOrdinaryResumeRecoveryRepair(ctx, socket, e, grant)
	if err != nil {
		t.Fatal("unix execute", err)
	}
	replay, found, err := LookupOrdinaryResumeRecoveryRepair(ctx, socket, c)
	if err != nil || !found || replay.SHA256() != r.SHA256() {
		t.Fatal("unix lookup", found, err)
	}
	// A prepare grant cannot authorize mutation even for the same valid execution.
	bad, err := signer.SignCheckpoint(executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, e.SHA256(), c.Command.Resume.Manifest.Source.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, now, now.Add(25*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ExecuteOrdinaryResumeRecoveryRepair(ctx, socket, e, bad); err == nil {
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
