package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, handler http.HandlerFunc, timeout time.Duration) *Client {
	t.Helper()
	return testClientConns(t, handler, timeout, nil)
}

// testClientConns is testClient whose server reports each connection's
// state changes to connState (nil: none).
func testClientConns(t *testing.T, handler http.HandlerFunc, timeout time.Duration, connState func(net.Conn, http.ConnState)) *Client {
	t.Helper()
	// Keep paths below sockaddr_un's limit even on macOS's long test-temp paths.
	dir, err := os.MkdirTemp("/tmp", "fc-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ConnState: connState}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	client, err := New(socket, timeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestTypedLifecycleWireContract(t *testing.T) {
	ctx := context.Background()
	type expected struct {
		method, path string
		body         map[string]any
	}
	cases := []expected{
		{"PUT", "/machine-config", map[string]any{"vcpu_count": float64(2), "mem_size_mib": float64(256), "smt": false}},
		{"PUT", "/boot-source", map[string]any{"kernel_image_path": "/vmlinux", "boot_args": "console=ttyS0"}},
		{"PUT", "/drives/root", map[string]any{"drive_id": "root", "path_on_host": "/root.ext4", "is_root_device": true, "is_read_only": false}},
		{"PUT", "/network-interfaces/eth0", map[string]any{"iface_id": "eth0", "host_dev_name": "tap0", "guest_mac": "06:00:0a:fa:00:02"}},
		{"PUT", "/vsock", map[string]any{"guest_cid": float64(3), "uds_path": "/vsock.sock"}},
		{"PUT", "/actions", map[string]any{"action_type": "InstanceStart"}},
		{"PATCH", "/vm", map[string]any{"state": "Paused"}},
		{"PUT", "/snapshot/create", map[string]any{"mem_file_path": "/memory", "snapshot_path": "/state", "snapshot_type": "Full"}},
		{"PUT", "/snapshot/load", map[string]any{"mem_backend": map[string]any{"backend_type": "File", "backend_path": "/memory"}, "snapshot_path": "/state", "resume_vm": false, "clock_realtime": true, "vsock_override": map[string]any{"uds_path": "/new-vsock"}}},
		{"PATCH", "/vm", map[string]any{"state": "Resumed"}},
	}
	var index atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := int(index.Add(1)) - 1
		if n >= len(cases) {
			t.Error("extra request")
			w.WriteHeader(500)
			return
		}
		want := cases[n]
		if r.Method != want.method || r.URL.Path != want.path {
			t.Errorf("request %s %s; want %s %s", r.Method, r.URL.Path, want.method, want.path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got, _ := json.Marshal(body)
		expected, _ := json.Marshal(want.body)
		if string(got) != string(expected) {
			t.Errorf("body %s; want %s", got, expected)
		}
		w.WriteHeader(204)
	}, time.Second)
	calls := []func() error{
		func() error { return client.ConfigureMachine(ctx, MachineConfig{VCPUCount: 2, MemSizeMiB: 256}) },
		func() error {
			return client.ConfigureBoot(ctx, BootSource{KernelImagePath: "/vmlinux", BootArgs: "console=ttyS0"})
		},
		func() error {
			return client.ConfigureDrive(ctx, Drive{DriveID: "root", PathOnHost: "/root.ext4", IsRootDevice: true})
		},
		func() error {
			return client.ConfigureNetwork(ctx, NetworkInterface{IfaceID: "eth0", HostDevName: "tap0", GuestMAC: "06:00:0a:fa:00:02"})
		},
		func() error { return client.ConfigureVsock(ctx, Vsock{GuestCID: 3, UDSPath: "/vsock.sock"}) },
		func() error { return client.Start(ctx) }, func() error { return client.Pause(ctx) },
		func() error {
			return client.CreateFullSnapshot(ctx, SnapshotPaths{MemoryPath: "/memory", StatePath: "/state"})
		},
		func() error {
			return client.LoadSnapshot(ctx, LoadSnapshot{MemoryPath: "/memory", StatePath: "/state", ClockRealtime: true, VsockPath: "/new-vsock"})
		},
		func() error { return client.Resume(ctx) },
	}
	for _, call := range calls {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if int(index.Load()) != len(cases) {
		t.Fatal("missing requests")
	}
}

func TestInspectAndInvalidReplies(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", `{"app_name":"Firecracker","id":"one","state":"Running","vmm_version":"1.16.0"}`, true},
		{"missing", `{"id":"one"}`, false}, {"malformed", `{`, false},
		{"trailing", `{"id":"one"} {}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, tc.body) }, time.Second)
			info, err := c.Inspect(context.Background())
			if (err == nil) != tc.valid {
				t.Fatalf("info=%+v err=%v", info, err)
			}
		})
	}
}

func TestErrorsBoundedAndNoRedirect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		large  bool
	}{
		{"fault", 400, `{"fault_message":"private/path rejected"}`, false},
		{"wrong_success_status", 200, `{}`, false},
		{"redirect", 307, ``, false},
		{"large", 500, strings.Repeat("x", MaxResponseBytes+1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "http://example.invalid/secret")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}, time.Second)
			err := c.Start(context.Background())
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.large {
				if !errors.Is(err, ErrResponseTooLarge) {
					t.Fatal(err)
				}
			} else {
				var api *APIError
				if !errors.As(err, &api) || api.StatusCode != tc.status {
					t.Fatal(err)
				}
				if strings.Contains(err.Error(), "private/path") {
					t.Fatal("fault leaked in error string")
				}
			}
			if calls.Load() != 1 {
				t.Fatal("mutation was retried or redirected")
			}
		})
	}
}

func TestDeadlineIncludesBody(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}, 80*time.Millisecond)
	started := time.Now()
	_, err := c.Inspect(context.Background())
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("expected timeout; got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("body deadline not enforced")
	}
}

func TestContextCancellationAndValidation(t *testing.T) {
	var calls atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) }, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	ctx = context.Background()
	checks := []error{
		c.ConfigureDrive(ctx, Drive{DriveID: "../vm", PathOnHost: "/data"}),
		c.ConfigureBoot(ctx, BootSource{KernelImagePath: "/a/../kernel"}),
		c.ConfigureVsock(ctx, Vsock{GuestCID: 2, UDSPath: "/sock"}),
		c.ConfigureMachine(ctx, MachineConfig{VCPUCount: 3, MemSizeMiB: 256}),
		c.LoadSnapshot(ctx, LoadSnapshot{MemoryPath: "/same", StatePath: "/same"}),
		c.ConfigureBoot(ctx, BootSource{KernelImagePath: "/kernel", BootArgs: strings.Repeat("x", maxRequestBytes)}),
	}
	for _, err := range checks {
		if err == nil {
			t.Fatal("invalid config accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached server")
	}
}

func TestNetworkRejectsUnsafeInterfaceInput(t *testing.T) {
	c := testClient(t, func(http.ResponseWriter, *http.Request) { t.Error("invalid network request reached API") }, time.Second)
	for _, cfg := range []NetworkInterface{{IfaceID: "../x", HostDevName: "tap0", GuestMAC: "06:00:0a:fa:00:02"}, {IfaceID: "eth0", HostDevName: "interface-name-too-long", GuestMAC: "06:00:0a:fa:00:02"}, {IfaceID: "eth0", HostDevName: "tap0", GuestMAC: "ff:ff:ff:ff:ff:ff"}, {IfaceID: "eth0", HostDevName: "tap0", GuestMAC: "invalid"}} {
		if c.ConfigureNetwork(context.Background(), cfg) == nil {
			t.Fatal("accepted unsafe network input", cfg)
		}
	}
}

func TestSnapshotNetworkOverrideKeepsGuestPaused(t *testing.T) {
	calls := 0
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "PUT" || r.URL.Path != "/snapshot/load" {
			t.Fatal("unexpected request")
		}
		var body struct {
			Resume  bool              `json:"resume_vm"`
			Network []NetworkOverride `json:"network_overrides"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Resume || len(body.Network) != 1 || body.Network[0] != (NetworkOverride{IfaceID: "eth0", HostDevName: "tap0"}) {
			t.Fatalf("unsafe load %+v", body)
		}
		w.WriteHeader(204)
	}, time.Second)
	valid := LoadSnapshot{MemoryPath: "/memory", StatePath: "/state", NetworkOverrides: []NetworkOverride{{IfaceID: "eth0", HostDevName: "tap0"}}}
	if e := client.LoadSnapshot(context.Background(), valid); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]NetworkOverride{{{IfaceID: "eth1", HostDevName: "tap0"}}, {{IfaceID: "eth0", HostDevName: "foreign"}}, {{IfaceID: "eth0", HostDevName: "tap0"}, {IfaceID: "eth0", HostDevName: "tap0"}}} {
		valid.NetworkOverrides = bad
		if e := client.LoadSnapshot(context.Background(), valid); e == nil {
			t.Fatal("unsafe override accepted")
		}
	}
	if calls != 1 {
		t.Fatal("rejected input reached API")
	}
}

// A full snapshot is answered only after Firecracker wrote the guest memory
// file, so it outlives the short per-call bound (W3″: 2 s per call left a
// 512 MiB guest paused with a retained suspend intent). Every other request,
// including Pause, keeps the per-call bound, and the caller's context still
// bounds the snapshot.
func TestSnapshotCreateOutlivesPerCallTimeout(t *testing.T) {
	const perCall = 80 * time.Millisecond
	var snapshots atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		// Consume the body so the server notices the client hang up and the
		// handlers below end with the request rather than outliving the test.
		_, _ = io.Copy(io.Discard, r.Body)
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/snapshot/create":
			snapshots.Add(1)
			select {
			case <-time.After(6 * perCall):
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			}
		case r.Method == http.MethodPatch && r.URL.Path == "/vm":
			<-r.Context().Done()
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, perCall)
	paths := SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"}
	if err := c.CreateFullSnapshot(context.Background(), paths); err != nil {
		t.Fatalf("snapshot within SnapshotCreateTimeout failed: %v", err)
	}
	started := time.Now()
	var timeout net.Error
	if err := c.Pause(context.Background()); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("pause must keep the per-call bound; got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("per-call bound not enforced for pause")
	}
	ctx, cancel := context.WithTimeout(context.Background(), perCall)
	defer cancel()
	started = time.Now()
	if err := c.CreateFullSnapshot(ctx, paths); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("snapshot must honor the caller's deadline; got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("caller deadline not enforced for snapshot")
	}
	if snapshots.Load() != 2 {
		t.Fatalf("snapshot requests = %d, want 2 (never retried)", snapshots.Load())
	}
}

func TestSnapshotCreateTimeoutIsAtLeastPerCallTimeout(t *testing.T) {
	c, err := New("/tmp/fc-unused.sock", 2*SnapshotCreateTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.snapshot.Timeout != 2*SnapshotCreateTimeout || c.http.Timeout != 2*SnapshotCreateTimeout {
		t.Fatalf("snapshot %v, per-call %v", c.snapshot.Timeout, c.http.Timeout)
	}
	c, err = New("/tmp/fc-unused.sock", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.snapshot.Timeout != SnapshotCreateTimeout || c.http.Timeout != 2*time.Second {
		t.Fatalf("snapshot %v, per-call %v", c.snapshot.Timeout, c.http.Timeout)
	}
}

// Cancelling the caller's context aborts an in-flight snapshot create at once,
// even though SnapshotCreateTimeout is far longer, and the exchange is torn
// down on the Firecracker side too: the API server observes the request end
// rather than keeping a connection open behind the caller.
func TestSnapshotCreateCancelAbortsExchange(t *testing.T) {
	const perCall = 80 * time.Millisecond
	started, ended := make(chan struct{}), make(chan struct{})
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/snapshot/create" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			return
		}
		// With the body consumed, the server observes the client hang up.
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-r.Context().Done():
			close(ended)
		case <-time.After(10 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		}
	}, perCall)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; time.Sleep(2 * perCall); cancel() }()
	begun := time.Now()
	err := c.CreateFullSnapshot(ctx, SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("snapshot must stop on cancel; got %v", err)
	}
	if time.Since(begun) > 2*time.Second {
		t.Fatal("cancel did not abort the snapshot exchange")
	}
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("Firecracker side never observed the aborted exchange")
	}
}

// connCounter records the server-side connections a test client opened and
// how many of them the server has seen closed.
type connCounter struct{ opened, closed atomic.Int32 }

func (c *connCounter) state(_ net.Conn, s http.ConnState) {
	switch s {
	case http.StateNew:
		c.opened.Add(1)
	case http.StateClosed, http.StateHijacked:
		c.closed.Add(1)
	}
}

// The snapshot-create client shares the session's single connection slot: a
// per-call request issued while PUT /snapshot/create is in flight waits for
// it and then reuses the same connection, rather than reaching Firecracker
// on a second one.
func TestSnapshotCreateSharesTheSessionConnectionSlot(t *testing.T) {
	var conns connCounter
	var inFlight atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	c := testClientConns(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/snapshot/create":
			inFlight.Store(true)
			close(started)
			<-release
			inFlight.Store(false)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch && r.URL.Path == "/vm":
			if inFlight.Load() {
				t.Error("a per-call request reached Firecracker while the snapshot create held the connection slot")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}, 2*time.Second, conns.state)
	snapshot := make(chan error, 1)
	go func() {
		snapshot <- c.CreateFullSnapshot(context.Background(), SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"})
	}()
	<-started
	pause := make(chan error, 1)
	go func() { pause <- c.Pause(context.Background()) }()
	select {
	case e := <-pause:
		t.Fatalf("pause finished while the snapshot create held the slot: %v", e)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if e := <-snapshot; e != nil {
		t.Fatal(e)
	}
	if e := <-pause; e != nil {
		t.Fatal(e)
	}
	if n := conns.opened.Load(); n != 1 {
		t.Fatalf("connections opened = %d, want 1 shared by both clients", n)
	}
}

// One Close releases the connection the snapshot-create client used: both
// clients share the transport Close drains.
func TestCloseReleasesTheSnapshotCreateConnection(t *testing.T) {
	var conns connCounter
	c := testClientConns(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}, 2*time.Second, conns.state)
	if e := c.CreateFullSnapshot(context.Background(), SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"}); e != nil {
		t.Fatal(e)
	}
	if n := conns.opened.Load(); n != 1 {
		t.Fatalf("connections opened = %d, want 1", n)
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for conns.closed.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("Close left the snapshot create's connection open")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// PUT /snapshot/create never follows a redirect, even one back to the same
// socket: the redirect is returned as an API error and the target is never
// requested.
func TestSnapshotCreateNoRedirect(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound, http.StatusSeeOther} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var snapshots, followed atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Method == http.MethodPut && r.URL.Path == "/snapshot/create" {
					snapshots.Add(1)
					w.Header().Set("Location", "/snapshot/redirected")
					w.WriteHeader(status)
					return
				}
				followed.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}, time.Second)
			err := c.CreateFullSnapshot(context.Background(), SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"})
			var api *APIError
			if !errors.As(err, &api) || api.StatusCode != status || api.Path != "/snapshot/create" {
				t.Fatalf("want the %d as an API error, got %v", status, err)
			}
			if snapshots.Load() != 1 || followed.Load() != 0 {
				t.Fatalf("snapshot requests %d, followed %d: the redirect was followed", snapshots.Load(), followed.Load())
			}
		})
	}
}

// A lost response after the server consumed the full PUT leaves the result
// unknown. The client must surface the failure without replaying the mutation
// and release its single connection slot for the caller's next inspection.
func TestSnapshotCreateLostResponseDoesNotReplay(t *testing.T) {
	var requests atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		step := requests.Add(1)
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read request %d: %v", step, err)
			return
		}
		switch {
		case step == 1 && r.Method == http.MethodPatch && r.URL.Path == "/vm":
			w.WriteHeader(http.StatusNoContent)
		case step == 2 && r.Method == http.MethodPut && r.URL.Path == "/snapshot/create":
			panic(http.ErrAbortHandler)
		case step == 3 && r.Method == http.MethodGet && r.URL.Path == "/":
			fmt.Fprint(w, `{"app_name":"Firecracker","id":"vm","state":"Paused","vmm_version":"1.16.0"}`)
		default:
			t.Errorf("unexpected request %d: %s %s", step, r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}, 2*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	err := c.CreateFullSnapshot(ctx, SnapshotPaths{MemoryPath: "/memory.bin", StatePath: "/state.bin"})
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a dropped response, got %v", err)
	}
	info, err := c.Inspect(ctx)
	if err != nil || info.State != "Paused" || requests.Load() != 3 {
		t.Fatalf("inspect after lost response: %+v, %v, requests=%d", info, err, requests.Load())
	}
}
