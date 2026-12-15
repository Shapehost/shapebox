package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/execidentity"
	"github.com/shapehost/shapebox/internal/guestexec"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

type androidServer struct {
	mu              sync.Mutex
	posts           []map[string]any
	install         machines.ExecRecord
	describe        machines.ExecRecord
	pending         int
	mutateAdmission func(*machines.ExecRecord)
	// lose drops this many install admission replies after admitting them.
	lose     int
	admitted map[string]bool
}

const (
	cliProject  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cliMachine  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	describeOp  = "cccccccccccccccccccccccccccccccc"
	installOp   = "dddddddddddddddddddddddddddddddd"
	cliTransfer = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

var cliBinding = androidops.Binding{Version: 2, GuestBootID: "11111111-2222-3333-4444-555555555555", AgentEpoch: strings.Repeat("b", 32), ProfileSHA256: strings.Repeat("c", 64), ContainerID: strings.Repeat("d", 64), ContainerEpoch: strings.Repeat("e", 64)}

func androidRecord(id, status string) machines.ExecRecord {
	return machines.ExecRecord{ID: id, Status: status, ProjectID: cliProject, MachineID: cliMachine, StartOperationID: strings.Repeat("f", 32), CommandSHA256: id + id}
}

func completed(id string, stdout any) machines.ExecRecord {
	raw, _ := json.Marshal(stdout)
	code := 0
	r := androidRecord(id, "completed")
	r.Result = &guestexec.Result{Version: 1, ExecID: id, CommandSHA256: r.CommandSHA256, Status: "completed", ExitCode: &code, Stdout: raw}
	return r
}

func (s *androidServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/login" {
		http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie", Path: "/", HttpOnly: true})
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
		return
	}
	base := "/v1/projects/" + cliProject + "/machines/" + cliMachine + "/android/actions"
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base:
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		json.Unmarshal(raw, &body)
		s.posts = append(s.posts, body)
		id := describeOp
		if body["action"] == "install" {
			id = installOp
			key, _ := body["key"].(string)
			if s.admitted == nil {
				s.admitted = map[string]bool{}
			}
			s.admitted[key] = true
			if s.lose > 0 {
				s.lose--
				w.WriteHeader(502)
				return
			}
		}
		w.WriteHeader(202)
		rec := androidRecord(id, "pending")
		if s.mutateAdmission != nil {
			s.mutateAdmission(&rec)
		}
		json.NewEncoder(w).Encode(map[string]any{"operation": rec, "replayed": false})
	case r.Method == http.MethodGet && r.URL.Path == base+"/"+describeOp:
		json.NewEncoder(w).Encode(s.describe)
	case r.Method == http.MethodGet && r.URL.Path == base+"/"+installOp:
		if s.pending > 0 {
			s.pending--
			json.NewEncoder(w).Encode(androidRecord(installOp, "pending"))
			return
		}
		json.NewEncoder(w).Encode(s.install)
	default:
		http.NotFound(w, r)
	}
}

func androidCLI(t *testing.T, s *androidServer) (string, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	c, e := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	return dir, server
}

func newAndroidServer() *androidServer {
	s := &androidServer{}
	s.describe = completed(describeOp, androidops.Result{Version: 1, OperationID: describeOp, DeviceID: cliMachine, Action: "describe", Binding: cliBinding})
	refused := androidops.Result{Version: 1, OperationID: installOp, DeviceID: cliMachine, Action: "install", Binding: cliBinding, Package: "org.example.arm", Refusal: androidops.RefusalNativeABI, APKNativeABIs: []string{"arm64-v8a"}}
	s.install = completed(installOp, refused)
	s.install.AndroidRefusal = androidops.RefusalOf(refused)
	return s
}

// The describe step is never replayed, so it uses a fresh expiring identity
// that the server admits now and exec retirement can later collect, not a
// permanent legacy key.
func expiringKey(k string) bool {
	w, e := execidentity.Parse(k)
	return e == nil && w != 0 && execidentity.ValidAt(w, 0, time.Now(), true)
}

func TestAndroidInstallCLIReportsTypedRefusal(t *testing.T) {
	s := newAndroidServer()
	s.pending = 1
	dir, server := androidCLI(t, s)
	var out bytes.Buffer
	e := userCommandInput([]string{"android-install", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine, "--transfer-id", cliTransfer, "--request", "probe-1", "--interval", "1s"}, strings.NewReader(""), &out)
	var refused *AndroidRefusalError
	if !errors.As(e, &refused) || refused.Refusal.Code != "apk_native_abi_unsupported" || !strings.HasPrefix(e.Error(), "apk_native_abi_unsupported: APK refused before install") {
		t.Fatalf("error %v", e)
	}
	if !strings.Contains(out.String(), `"android_refusal"`) || !strings.Contains(out.String(), `"apk_native_abis": [`) {
		t.Fatal("record not printed", out.String())
	}
	if s.pending != 0 {
		t.Fatal("pending operation not polled to completion")
	}
	if len(s.posts) != 2 || s.posts[0]["action"] != "describe" || s.posts[1]["action"] != "install" || s.posts[1]["transfer_id"] != cliTransfer {
		t.Fatalf("posts %v", s.posts)
	}
	sent, _ := json.Marshal(s.posts[1]["binding"])
	var got androidops.Binding
	if json.Unmarshal(sent, &got) != nil || got != cliBinding {
		t.Fatalf("install binding %s, want the described %+v", sent, cliBinding)
	}
	if k0, k1 := s.posts[0]["key"].(string), s.posts[1]["key"].(string); k0 == k1 || !expiringKey(k0) || k1 != androidInstallKey(cliProject, cliMachine, cliTransfer, "probe-1") {
		t.Fatalf("keys %q %q", k0, k1)
	}
}

func successfulInstall() androidops.Result {
	return androidops.Result{Version: 1, OperationID: installOp, DeviceID: cliMachine, Action: "install", Binding: cliBinding, Package: "org.example.demo", InstalledSHA256: strings.Repeat("a", 64)}
}

func TestAndroidInstallCLIOrdinaryOutcomes(t *testing.T) {
	s := newAndroidServer()
	s.install = completed(installOp, successfulInstall())
	dir, server := androidCLI(t, s)
	args := func(action string, extra ...string) []string {
		return append([]string{action, "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine, "--interval", "1s"}, extra...)
	}
	var out bytes.Buffer
	if e := userCommandInput(args("android-install", "--transfer-id", cliTransfer, "--request", "app-1"), strings.NewReader(""), &out); e != nil {
		t.Fatal("ordinary install failed", e)
	}
	out.Reset()
	if e := userCommandInput(args("android-operation", "--operation", installOp), strings.NewReader(""), &out); e != nil || !strings.Contains(out.String(), installOp) {
		t.Fatal("operation read", e, out.String())
	}
	s.install = completed(installOp, nil)
	*s.install.Result.ExitCode = 1
	out.Reset()
	if e := userCommandInput(args("android-operation", "--operation", installOp), strings.NewReader(""), &out); e == nil || !strings.Contains(out.String(), installOp) {
		t.Fatal("failed execution must keep its diagnostic record", e, out.String())
	}
	rejected := androidRecord(installOp, "rejected")
	s.install = rejected
	out.Reset()
	if e := userCommandInput(args("android-operation", "--operation", installOp), strings.NewReader(""), &out); e == nil || !strings.Contains(e.Error(), "not confirmed (rejected)") {
		t.Fatal("rejected record reported as success", e)
	}
	s.install = androidRecord(installOp, "unknown")
	out.Reset()
	if e := userCommandInput(args("android-operation", "--operation", installOp), strings.NewReader(""), &out); e == nil || !strings.Contains(e.Error(), "not confirmed") {
		t.Fatal("unknown outcome reported as success", e)
	}
	s.describe = androidRecord(describeOp, "unknown")
	posts := len(s.posts)
	if e := userCommandInput(args("android-install", "--transfer-id", cliTransfer, "--request", "app-2"), strings.NewReader(""), &out); e == nil || len(s.posts) != posts+1 {
		t.Fatal("install admitted without a confirmed describe", e, len(s.posts)-posts)
	}
}

func TestAndroidCLIFlagsRefusedBeforeRequests(t *testing.T) {
	s := newAndroidServer()
	dir, server := androidCLI(t, s)
	for _, extra := range [][]string{
		{"android-install"},
		{"android-install", "--transfer-id", cliTransfer},
		{"android-install", "--transfer-id", cliTransfer, "--request", "-bad"},
		{"android-install", "--transfer-id", cliTransfer, "--request", "a/b"},
		{"android-install", "--transfer-id", cliTransfer, "--request", "r", "--operation", installOp},
		{"android-operation", "--operation", installOp, "--request", "r"},
		{"android-operation"},
		{"android-operation", "--operation", installOp, "--transfer-id", cliTransfer},
		{"android-operation", "--operation", installOp, "--interval", "0s"},
		{"android-operation", "--operation", installOp, "--timeout", "31m"},
		{"android-operation", "--operation", installOp, "extra"},
	} {
		argv := append([]string{extra[0], "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine}, extra[1:]...)
		var out bytes.Buffer
		if e := userCommandInput(argv, strings.NewReader(""), &out); e == nil || out.Len() != 0 {
			t.Fatalf("%v accepted: %v", extra, e)
		}
	}
	if len(s.posts) != 0 {
		t.Fatal("invalid flags reached the server", s.posts)
	}
}

// A lost install reply is resolved by rerunning with the same request name:
// the replay carries the same admission key, so the server replays the one
// admitted install instead of admitting another.
func TestAndroidInstallCLIReplaysLostAdmission(t *testing.T) {
	s := newAndroidServer()
	s.lose = 1
	dir, server := androidCLI(t, s)
	argv := []string{"android-install", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine, "--transfer-id", cliTransfer, "--request", "probe-1", "--interval", "1s"}
	var out bytes.Buffer
	if e := userCommandInput(argv, strings.NewReader(""), &out); e == nil || !strings.Contains(e.Error(), "same --request") || out.Len() != 0 {
		t.Fatal("lost admission not reported with its replay instruction", e, out.String())
	}
	var refused *AndroidRefusalError
	if e := userCommandInput(argv, strings.NewReader(""), &out); !errors.As(e, &refused) {
		t.Fatal("replay did not resolve the operation", e)
	}
	if len(s.admitted) != 1 || !s.admitted[androidInstallKey(cliProject, cliMachine, cliTransfer, "probe-1")] {
		t.Fatalf("install keys %v, want one stable key", s.admitted)
	}
	for _, other := range [][4]string{{cliProject, cliMachine, cliTransfer, "probe-2"}, {cliProject, cliMachine, strings.Repeat("f", 32), "probe-1"}, {cliProject, strings.Repeat("c", 32), cliTransfer, "probe-1"}, {strings.Repeat("c", 32), cliMachine, cliTransfer, "probe-1"}} {
		if androidInstallKey(other[0], other[1], other[2], other[3]) == androidInstallKey(cliProject, cliMachine, cliTransfer, "probe-1") {
			t.Fatal("install key ignores", other)
		}
	}
}

func TestAndroidInstallCLIRejectsMismatchedResponses(t *testing.T) {
	type mismatch struct {
		name      string
		mutate    func(*androidServer)
		wantPosts int
		wantID    string
	}
	tests := []mismatch{
		{"foreign admission", func(s *androidServer) { s.mutateAdmission = func(r *machines.ExecRecord) { r.ProjectID = cliMachine } }, 1, ""},
		{"truncated describe", func(s *androidServer) { s.describe.Result.Truncated = true }, 1, describeOp},
		{"timed out describe", func(s *androidServer) { s.describe.Result.TimedOut = true }, 1, describeOp},
		{"canceled describe", func(s *androidServer) { s.describe.Result.Canceled = true }, 1, describeOp},
		{"foreign project", func(s *androidServer) { s.install.ProjectID = cliMachine }, 2, installOp},
		{"foreign machine", func(s *androidServer) { s.install.MachineID = cliProject }, 2, installOp},
		{"changed start", func(s *androidServer) { s.install.StartOperationID = cliMachine }, 2, installOp},
		{"changed command", func(s *androidServer) {
			s.install.CommandSHA256 = strings.Repeat("a", 64)
			s.install.Result.CommandSHA256 = s.install.CommandSHA256
		}, 2, installOp},
		{"foreign execution", func(s *androidServer) { s.install.Result.ExecID = describeOp }, 2, installOp},
		{"foreign result hash", func(s *androidServer) { s.install.Result.CommandSHA256 = strings.Repeat("f", 64) }, 2, installOp},
		{"nested failure", func(s *androidServer) { s.install.Result.Status = "rejected" }, 2, installOp},
		{"hidden refusal", func(s *androidServer) { s.install.AndroidRefusal = nil }, 2, installOp},
		{"contradictory refusal", func(s *androidServer) { s.install.AndroidRefusal.Installed = true }, 2, installOp},
		{"foreign refusal package", func(s *androidServer) { s.install.AndroidRefusal.Package = "org.example.other" }, 2, installOp},
		{"spurious refusal", func(s *androidServer) { s.install.Result = completed(installOp, successfulInstall()).Result }, 2, installOp},
	}
	for name, mutate := range map[string]func(*androidops.Result){
		"guest operation": func(r *androidops.Result) { r.OperationID = describeOp },
		"guest machine":   func(r *androidops.Result) { r.DeviceID = cliProject },
		"guest action":    func(r *androidops.Result) { r.Action = "list"; r.InstalledSHA256 = ""; r.Package = "" },
		"changed runtime": func(r *androidops.Result) { r.Binding.ContainerEpoch = strings.Repeat("f", 64) },
		"missing digest":  func(r *androidops.Result) { r.InstalledSHA256 = "" },
		"invalid digest":  func(r *androidops.Result) { r.InstalledSHA256 = "bad" },
	} {
		tests = append(tests, mismatch{name, func(s *androidServer) { r := successfulInstall(); mutate(&r); s.install = completed(installOp, r) }, 2, installOp})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newAndroidServer()
			tc.mutate(s)
			dir, server := androidCLI(t, s)
			var out bytes.Buffer
			err := userCommandInput([]string{"android-install", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine, "--transfer-id", cliTransfer, "--request", "bad-reply"}, strings.NewReader(""), &out)
			var refused *AndroidRefusalError
			if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), tc.wantID) || out.Len() != 0 || len(s.posts) != tc.wantPosts {
				t.Fatalf("unexpected result: %v, output %q, posts %d", err, out.String(), len(s.posts))
			}
		})
	}
}

func TestAndroidOperationPinsFirstPendingRecord(t *testing.T) {
	s := newAndroidServer()
	s.pending = 1
	s.install.StartOperationID = cliProject
	dir, server := androidCLI(t, s)
	var out bytes.Buffer
	err := userCommandInput([]string{"android-operation", "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", cliProject, "--machine", cliMachine, "--operation", installOp, "--interval", "1s"}, strings.NewReader(""), &out)
	if err == nil || !strings.Contains(err.Error(), installOp+" identity mismatch") || out.Len() != 0 || len(s.posts) != 0 {
		t.Fatalf("changed operation was accepted: %v, output %q", err, out.String())
	}
}

// The CLI never receives the private upload descriptor. Supply a real
// committed transfer here so ValidFor independently checks the same replies.
func androidUploadFixture(t *testing.T) *androidops.Upload {
	t.Helper()
	now := time.Now().UTC()
	digest := successfulInstall().InstalledSHA256
	c := fs.Command{Version: fs.Version, Runtime: fs.Runtime{
		GuestBootID: cliBinding.GuestBootID, AgentEpoch: cliBinding.AgentEpoch,
		ProjectID: cliProject, MachineID: cliMachine, AssignmentID: cliMachine, StartOperationID: describeOp,
		StartCommandSHA256: digest, NodeID: "node", NodeGenerationSHA256: digest, MachineGeneration: 1, AssignmentEpoch: 1,
	}, TransferID: cliTransfer, Action: fs.ActionPut, Name: "demo.apk", Size: 3, ContentSHA256: digest, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, err := c.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	d := fs.Descriptor{Version: fs.Version, TransferID: cliTransfer, CommandSHA256: h, Size: c.Size, ContentSHA256: digest}
	dh, err := d.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	return &androidops.Upload{Command: c, Descriptor: d, Receipt: fs.Receipt{Version: fs.Version, TransferID: cliTransfer, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}}
}

func TestAndroidCLIObservationParity(t *testing.T) {
	display := androidorientation.Snapshot{Orientation: "portrait", Epoch: describeOp, Width: 720, Height: 1280, Ready: true}
	upload := androidUploadFixture(t)
	for _, action := range []string{"describe", "list", "logcat", "launch", "uninstall", "text", "orientation", "install", "refusal"} {
		t.Run(action, func(t *testing.T) {
			q := androidops.Request{Version: 1, Action: action, DeviceID: cliMachine, Binding: &cliBinding}
			r := androidops.Result{Version: 1, OperationID: installOp, DeviceID: cliMachine, Action: action, Binding: cliBinding}
			switch action {
			case "describe":
				q.Binding = nil
				r.Display = &display
			case "list":
				r.Packages = []string{"org.example.demo"}
			case "logcat":
				r.Log = "entry"
			case "launch", "uninstall":
				q.Package = "org.example.demo"
				r.Package = q.Package
				if action == "launch" {
					r.Activity = r.Package + "/.Main"
				}
			case "text":
				q.Text, q.DisplayEpoch = "hello", describeOp
			case "orientation":
				q.Orientation, q.DisplayEpoch = display.Orientation, cliTransfer
				r.Display = &display
			case "install", "refusal":
				q.Action, q.Upload = "install", upload
				r = successfulInstall()
				if action == "refusal" {
					r.InstalledSHA256 = ""
					r.Refusal = androidops.RefusalNativeABI
					r.APKNativeABIs = []string{"arm64-v8a"}
				}
			}
			if !r.ValidFor(q, installOp) {
				t.Fatal("invalid parity fixture")
			}
			for name, mutate := range map[string]func(*androidops.Result){
				"original":   func(*androidops.Result) {},
				"binding":    func(v *androidops.Result) { v.Binding.Version = 0 },
				"device":     func(v *androidops.Result) { v.DeviceID = cliProject },
				"operation":  func(v *androidops.Result) { v.OperationID = describeOp },
				"log":        func(v *androidops.Result) { v.LogTruncated = true },
				"packages":   func(v *androidops.Result) { v.Packages = []string{"org.example.app"} },
				"activity":   func(v *androidops.Result) { v.Activity = "invalid" },
				"digest":     func(v *androidops.Result) { v.InstalledSHA256 = "invalid" },
				"refusal":    func(v *androidops.Result) { v.Refusal = "invalid" },
				"abi":        func(v *androidops.Result) { v.APKNativeABIs = []string{"x86_64"} },
				"display":    func(v *androidops.Result) { v.Display = &display },
				"no display": func(v *androidops.Result) { v.Display = nil },
				"unready":    func(v *androidops.Result) { d := display; d.Ready = false; v.Display = &d },
			} {
				got := r
				mutate(&got)
				raw, err := json.Marshal(got)
				if err != nil {
					t.Fatal(err)
				}
				_, err = decodeAndroidObservation(raw, cliMachine, installOp)
				if (err == nil) != got.ValidFor(q, installOp) {
					t.Errorf("%s differs from guest contract", name)
				}
			}
		})
	}
}
