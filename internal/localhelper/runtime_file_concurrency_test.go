//go:build linux

package localhelper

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
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

type blockingFileAndExec struct{ blockingGuestExecutor }

func (f *blockingFileAndExec) File(ctx context.Context, _ guestfile.Command, _ executiongrant.Grant, _ string) (guestfile.Result, error) {
	f.entered <- struct{}{}
	<-ctx.Done()
	f.canceled <- struct{}{}
	return guestfile.Result{}, ctx.Err()
}

func TestRuntimeFileAndExecShareBoundWithoutStarvingLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Unix peer ownership requires root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(t.TempDir(), "helper.sock")
	uid := uint32(os.Getuid())
	cfg := Config{SocketPath: socket, SocketGID: uint32(os.Getgid()), AllowedUID: &uid}
	observed := runtimeObservation()
	now := time.Now().UTC()
	command := guestexec.Command{Version: 1, ExecID: strings.Repeat("1", 32), ProjectID: strings.Repeat("2", 32), MachineID: strings.Repeat("3", 32), AssignmentID: strings.Repeat("4", 32), StartOperationID: strings.Repeat("5", 32), StartCommandSHA256: strings.Repeat("6", 64), NodeID: "node-a", NodeGenerationSHA256: observed.SHA256, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/sleep", "30"}, Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: 1024, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := command.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignExec(hash, command.NodeID, command.NodeGenerationSHA256, command.StartOperationID, command.ExecID, now)
	if e != nil {
		t.Fatal(e)
	}
	body, e := json.Marshal(RuntimeExecRequest{Command: command, Grant: grant})
	if e != nil {
		t.Fatal(e)
	}
	fileCommand := guestfile.Command{Version: 1, FileID: strings.Repeat("7", 32), ProjectID: command.ProjectID, MachineID: command.MachineID, AssignmentID: command.AssignmentID, StartOperationID: command.StartOperationID, StartCommandSHA256: command.StartCommandSHA256, NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionGet, Name: "sample", TimeoutMS: 30000, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	fileHash, e := fileCommand.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	fileGrant, e := signer.SignFile(fileHash, fileCommand.NodeID, fileCommand.NodeGenerationSHA256, fileCommand.StartOperationID, fileCommand.FileID, now)
	if e != nil {
		t.Fatal(e)
	}
	fileBody, e := json.Marshal(RuntimeFileRequest{Command: fileCommand, Grant: fileGrant})
	if e != nil {
		t.Fatal(e)
	}
	fake := &blockingFileAndExec{blockingGuestExecutor{entered: make(chan struct{}, 2), canceled: make(chan struct{}, 2)}}
	done := make(chan error, 1)
	go func() {
		done <- serveWithOperations(ctx, cfg, func(context.Context) (installer.Snapshot, error) { return installer.Snapshot{}, nil }, nil, nil, nil, nil, &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: command.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return observed, nil }})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("helper did not shut down")
		}
	})
	until := time.Now().Add(2 * time.Second)
	for {
		st, err := os.Lstat(socket)
		if err == nil && st.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("helper socket not ready")
		}
		time.Sleep(time.Millisecond)
	}
	post := func(path string, payload []byte) (int, error) {
		r, err := http.NewRequest("POST", "http://helper"+path, bytes.NewReader(payload))
		if err != nil {
			return 0, err
		}
		r.Header.Set("Content-Type", "application/json")
		client := unixHTTP(socket)
		client.Timeout = 5 * time.Second
		response, err := client.Do(r)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		return response.StatusCode, err
	}
	replies := make(chan error, 2)
	for i := 0; i < 2; i++ {
		path, payload := "/v1/linux-runtime/exec", body
		if i == 1 {
			path, payload = "/v1/linux-runtime/file", fileBody
		}
		go func() { _, err := post(path, payload); replies <- err }()
		select {
		case <-fake.entered:
		case <-time.After(time.Second):
			t.Fatal("exec not admitted")
		}
	}
	status, e := post("/v1/linux-runtime/exec", body)
	if e != nil || status != 503 {
		t.Fatal("third exec not bounded", status, e)
	}
	status, e = post("/v1/linux-runtime/file", fileBody)
	if e != nil || status != 503 {
		t.Fatal("file did not share saturated exec gate", status, e)
	}
	for _, endpoint := range []string{"/v1/linux-runtime/pty", "/v1/linux-runtime/pty-discovery"} {
		status, e = post(endpoint, []byte(`{}`))
		if e != nil || status != 503 {
			t.Fatal("PTY did not share saturated guest gate", endpoint, status, e)
		}
	}
	lifecycle := []byte(`{"operation_id":"` + command.StartOperationID + `"}`)
	for _, action := range []string{"inspect", "stop"} {
		status, e = post("/v1/linux-runtime/"+action, lifecycle)
		if e != nil || status != 200 {
			t.Fatal("exec starved lifecycle", action, status, e)
		}
	}
	// Teardown may close HTTP connections before the canceled handler writes its
	// response. Executor cancellation and bounded server drain remain mandatory.
	cancel()
	for i := 0; i < 2; i++ {
		select {
		case <-fake.canceled:
		case <-time.After(time.Second):
			t.Fatal("shutdown did not cancel executor")
		}
		select {
		case e := <-replies:
			if e != nil && !errors.Is(e, io.EOF) && !errors.Is(e, io.ErrUnexpectedEOF) {
				t.Fatal(e)
			}
		case <-time.After(time.Second):
			t.Fatal("exec HTTP handler did not drain")
		}
	}
}
