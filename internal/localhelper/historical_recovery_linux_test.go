//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/installer"
)

type historicalSocketFake struct {
	retirementHelperFake
	disposal disposalHelperFake
}

func (f *historicalSocketFake) PrepareCheckpointResumeDisposal(ctx context.Context, q hostruntime.CheckpointResumeDisposalPreparationRequest) (hostruntime.CheckpointResumeDisposalPreparation, error) {
	return f.disposal.PrepareCheckpointResumeDisposal(ctx, q)
}
func (f *historicalSocketFake) DisposeCheckpointResume(ctx context.Context, q hostruntime.CheckpointResumeDisposalExecution) (hostruntime.CheckpointResumeDisposalResult, error) {
	return f.disposal.DisposeCheckpointResume(ctx, q)
}
func (f *historicalSocketFake) LookupCheckpointResumeDisposal(ctx context.Context, q hostruntime.CheckpointResumeDisposalCommand) (hostruntime.CheckpointResumeDisposalResult, bool, error) {
	return f.disposal.LookupCheckpointResumeDisposal(ctx, q)
}
func (f *historicalSocketFake) RecoverStopped(context.Context, hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error) {
	panic("operator recovery must not be exposed")
}

func TestHistoricalHelperSocketKeepsOnlyRecoveryRoutes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership fixture")
	}
	uid := uint32(os.Getuid())
	dir := t.TempDir()
	socket := filepath.Join(dir, "helper.sock")
	command := retirementHelperCommand()
	fake := &historicalSocketFake{}
	cfg := Config{SocketPath: socket, AllowedUID: &uid, SocketGID: uint32(os.Getgid()), HistoricalRecovery: &hostruntime.RetainedRecoveryBinding{NodeGenerationSHA256: command.Resume.Identity.NodeGenerationSHA256}}
	h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.Resume.Manifest.Source.NodeID}, historicalGeneration: cfg.HistoricalRecovery.NodeGenerationSHA256}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveWithOperations(ctx, cfg, func(context.Context) (installer.Snapshot, error) { panic("preflight observation") }, func(context.Context, string) (hostruntime.Receipt, error) { panic("smoke") }, func(context.Context) (hostruntime.GenerationObservation, error) { panic("generation") }, nil, nil, h)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if st, e := os.Stat(socket); e == nil && st.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket startup timeout")
		}
		time.Sleep(time.Millisecond)
	}
	if _, e := os.Lstat(OperatorRecoverySocket(cfg)); !os.IsNotExist(e) {
		t.Fatal("operator socket created", e)
	}
	client := unixHTTP(socket)
	for _, path := range []string{"/v1/probe", "/v1/generation", "/v1/smoke", generationMetricsPath, ProcessMetricsPath, "/v1/operator/runtime-recover", "/v1/linux-runtime/start", checkpointPrefix + "resume", checkpointPrefix + "collect"} {
		r, e := client.Post("http://helper"+path, "application/json", bytes.NewBufferString("{}"))
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		if r.StatusCode != 403 {
			t.Fatal(path, r.StatusCode)
		}
	}
	for _, phase := range []string{"retirement", "disposal"} {
		var input any = checkpointResumeRetirementLookupRequest{command}
		if phase == "disposal" {
			input = checkpointResumeDisposalLookupRequest{disposalHelperCommand()}
		}
		raw, _ := json.Marshal(input)
		for i := 0; i < 2; i++ {
			r, e := client.Post("http://helper"+checkpointPrefix+"resume-"+phase+"-lookup", "application/json", bytes.NewReader(raw))
			if e != nil {
				t.Fatal(e)
			}
			body, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if r.StatusCode != http.StatusOK {
				t.Fatalf("lookup %s: %d %s", phase, r.StatusCode, body)
			}
		}
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown timeout")
	}
	if fake.calls != 2 || fake.disposal.calls != 2 {
		t.Fatal("lookup replay counts", fake.calls, fake.disposal.calls)
	}
	if _, e := os.Lstat(socket); !os.IsNotExist(e) {
		t.Fatal("owned socket remains", e)
	}
}
