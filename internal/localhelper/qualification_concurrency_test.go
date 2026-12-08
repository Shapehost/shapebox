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
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/machines"
)

type gatedRuntime struct {
	entered chan string
	release chan struct{}
}

func (f *gatedRuntime) wait(ctx context.Context, action string) error {
	f.entered <- action
	select {
	case <-f.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (f *gatedRuntime) Start(context.Context, string, string) (hostruntime.PersistentStatus, error) {
	return hostruntime.PersistentStatus{}, hostruntime.ErrInvalid
}
func (f *gatedRuntime) Inspect(ctx context.Context, id string) (hostruntime.PersistentStatus, error) {
	e := f.wait(ctx, "inspect")
	return hostruntime.PersistentStatus{OperationID: id}, e
}
func (f *gatedRuntime) Stop(ctx context.Context, id string) (hostruntime.PersistentStatus, error) {
	e := f.wait(ctx, "stop")
	return hostruntime.PersistentStatus{OperationID: id}, e
}
func (f *gatedRuntime) Delete(ctx context.Context, id, hash, deletion string) (hostruntime.DeleteReceipt, error) {
	e := f.wait(ctx, "delete")
	return hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: id, CommandSHA256: hash, DeleteOperationID: deletion, ProfileSHA256: strings.Repeat("a", 64), DeletedAt: time.Now().UTC(), RuntimeStopped: true, DisksRemoved: true}, e
}

func TestQualificationSmokeRuntimeHTTPAdmission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("Unix peer ownership requires root")
	}
	for _, enabled := range []bool{false, true} {
		name := "legacy"
		if enabled {
			name = "qualification"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			socket := filepath.Join(t.TempDir(), "helper.sock")
			uid := uint32(os.Getuid())
			cfg := Config{SocketPath: socket, SocketGID: uint32(os.Getgid()), AllowedUID: &uid}
			if enabled {
				cfg.QualificationReserve = &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}
			}
			enteredSmoke := make(chan struct{})
			releaseSmoke := make(chan struct{})
			runtime := &gatedRuntime{entered: make(chan string, 8), release: make(chan struct{})}
			g := runtimeObservation()
			artifacts, _ := json.Marshal(g.Generation.Artifacts)
			command := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: g.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: artifacts, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			deletion := strings.Repeat("d", 32)
			grant, e := signer.SignDelete(command.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, deletion, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			deleteBody, _ := json.Marshal(RuntimeDeleteRequest{Command: command, Grant: grant, DeleteOperationID: deletion})
			body := []byte(`{"operation_id":"` + command.OperationID + `"}`)
			done := make(chan error, 1)
			go func() {
				done <- serveWithOperations(ctx, cfg, func(context.Context) (installer.Snapshot, error) { return installer.Snapshot{}, nil }, func(ctx context.Context, _ string) (hostruntime.Receipt, error) {
					close(enteredSmoke)
					select {
					case <-releaseSmoke:
						return hostruntime.Receipt{}, nil
					case <-ctx.Done():
						return hostruntime.Receipt{}, ctx.Err()
					}
				}, nil, nil, nil, &runtimeHandler{manager: runtime, trust: RuntimeTrust{NodeID: command.NodeID, PublicKey: signer.PublicKey()}})
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case e := <-done:
					if e != nil {
						t.Error(e)
					}
				case <-time.After(5 * time.Second):
					t.Error("helper shutdown blocked")
				}
			})
			until := time.Now().Add(2 * time.Second)
			for {
				st, e := os.Lstat(socket)
				if e == nil && st.Mode().Perm() == 0660 {
					break
				}
				if time.Now().After(until) {
					t.Fatal("helper startup failed")
				}
				time.Sleep(time.Millisecond)
			}
			client := unixHTTP(socket)
			client.Timeout = 5 * time.Second
			post := func(path string, data []byte) (int, error) {
				req, e := http.NewRequestWithContext(ctx, "POST", "http://helper"+path, bytes.NewReader(data))
				if e != nil {
					return 0, e
				}
				req.Header.Set("Content-Type", "application/json")
				r, e := client.Do(req)
				if e != nil {
					return 0, e
				}
				defer r.Body.Close()
				_, e = io.Copy(io.Discard, r.Body)
				return r.StatusCode, e
			}
			smokeResult := make(chan error, 1)
			go func() { _, e := post("/v1/linux-smoke", body); smokeResult <- e }()
			select {
			case <-enteredSmoke:
			case <-time.After(time.Second):
				t.Fatal("smoke did not enter")
			}
			if !enabled {
				for _, path := range []string{"inspect", "stop", "delete"} {
					data := body
					if path == "delete" {
						data = deleteBody
					}
					code, e := post("/v1/linux-runtime/"+path, data)
					if e != nil || code != 503 {
						t.Fatal("legacy serialization changed", path, code, e)
					}
				}
			} else {
				results := make(chan error, 4)
				for _, path := range []string{"inspect", "stop", "delete", "inspect"} {
					data := body
					if path == "delete" {
						data = deleteBody
					}
					go func(path string, data []byte) {
						code, e := post("/v1/linux-runtime/"+path, data)
						if e == nil && code != 200 {
							e = hostruntime.ErrInvalid
						}
						results <- e
					}(path, data)
					select {
					case got := <-runtime.entered:
						if got != path {
							t.Fatal("wrong dispatch", got, path)
						}
					case <-time.After(time.Second):
						t.Fatal("runtime blocked by smoke", path)
					}
				}
				code, e := post("/v1/linux-runtime/inspect", body)
				if e != nil || code != 503 {
					t.Fatal("runtime admission unbounded", code, e)
				}
				code, e = post("/v1/linux-smoke", body)
				if e != nil || code != 503 {
					t.Fatal("qualification smoke admission unbounded", code, e)
				}
				close(runtime.release)
				for i := 0; i < 4; i++ {
					if e := <-results; e != nil {
						t.Fatal("runtime request failed", e)
					}
				}
			}
			close(releaseSmoke)
			if e := <-smokeResult; e != nil {
				t.Fatal(e)
			}
		})
	}
}
