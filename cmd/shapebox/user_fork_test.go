package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

// A restore (fork) through shapebox prints the server's JSON answer unchanged on
// standard output and the fork disclosure as one line on the notice stream.
// Older servers that send no disclosure still get the fixed fallback notice.
func TestUserRestorePrintsForkDisclosure(t *testing.T) {
	linux, _ := json.Marshal(machines.LinuxForkDisclosure())
	android, _ := json.Marshal(androidruntime.AndroidForkDisclosure())
	hostile, _ := json.Marshal(androidruntime.ForkDisclosure{Version: 1, Summary: "copies\x1b[2Jdisks\nreset"})
	answers := map[string]string{
		"/v1/projects/project1/snapshots/snap1/restore":   `{"machine":{"id":"m1","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false,"fork_disclosure":` + string(linux) + `}`,
		"/v1/projects/project1/publications/pub1/restore": `{"machine":{"id":"m2","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false,"fork_disclosure":` + string(android) + `}`,
		"/v1/projects/project1/snapshots/snap2/restore":   `{"machine":{"id":"m3","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false}`,
		"/v1/projects/project1/snapshots/snap3/restore":   `{"machine":{"id":"m4","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false,"fork_disclosure":{"version":2,"summary":"future"}}`,
		"/v1/projects/project1/snapshots/snap4/restore":   `{"machine":{"id":"m5","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false,"fork_disclosure":` + string(hostile) + `}`,
		"/v1/projects/project1/machines/machine1/start":   `{"machine":{"id":"machine1","project_id":"project1","operation_id":"create","current_operation_id":"start"},"fork_disclosure":` + string(linux) + `}`,
		"/v1/projects/project1/snapshots/snap5/restore":   `{"machine":{"id":"m6","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false,"fork_disclosure":{"version":1,"summary":"  "}}`,
		"/v1/projects/project1/publications/pub2/restore": `{"machine":{"id":"m7","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"replayed":false}`,
		"/v1/projects/project1/snapshots/snap6/restore":   `{"machine":{"id":"m8","project_id":"project1","operation_id":"fork","current_operation_id":"fork"},"fork_disclosure":"not-an-object"}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "cookie", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "user"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"can_manage":true}`))
			return
		}
		answer, ok := answers[r.URL.Path]
		if r.Method != http.MethodPost || !ok {
			t.Error("unexpected request", r.Method, r.URL.Path)
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(202)
		w.Write([]byte(answer))
	}))
	defer server.Close()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: server.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Login(context.Background(), "test@example.test", "password"); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	saved := userNotices
	defer func() { userNotices = saved }()
	run := func(t *testing.T, args ...string) (string, string) {
		t.Helper()
		var out, notices bytes.Buffer
		userNotices = &notices
		if err := userCommandInput(append(args, "--origin", server.URL, "--state-dir", dir, "--dev-loopback", "--project", "project1"), strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if json.Unmarshal(out.Bytes(), &decoded) != nil || decoded["machine"] == nil {
			t.Fatal("standard output is not the unchanged JSON answer", out.String())
		}
		return out.String(), notices.String()
	}
	out, notice := run(t, "snapshot-restore", "--snapshot", "snap1", "--request", "fork-linux")
	if notice != "Fork disclosure: "+machines.LinuxForkDisclosure().Summary+"\n" || !strings.Contains(out, `"fork_disclosure"`) || !strings.Contains(out, "app_credentials_and_tokens") || strings.Contains(out, "Fork disclosure:") {
		t.Fatal("Linux snapshot restore", out, notice)
	}
	// A replay of the same request name prints the same disclosure.
	if _, again := run(t, "snapshot-restore", "--snapshot", "snap1", "--request", "fork-linux"); again != notice {
		t.Fatal("replayed restore changed its disclosure", again)
	}
	if _, notice = run(t, "publication-restore", "--publication", "pub1", "--request", "fork-android"); notice != "Fork disclosure: "+androidruntime.AndroidForkDisclosure().Summary+"\n" {
		t.Fatal("Android publication restore", notice)
	}
	for _, c := range []struct{ name, flag, id string }{{"older server", "--snapshot", "snap2"}, {"unknown version", "--snapshot", "snap3"}, {"blank summary", "--snapshot", "snap5"}, {"older server publication", "--publication", "pub2"}, {"malformed field", "--snapshot", "snap6"}} {
		action := "snapshot-restore"
		if c.flag == "--publication" {
			action = "publication-restore"
		}
		if _, notice = run(t, action, c.flag, c.id, "--request", "fork-"+c.id); notice != forkDisclosureFallback+"\n" {
			t.Fatal(c.name, "fallback notice", notice)
		}
	}
	if _, notice = run(t, "snapshot-restore", "--snapshot", "snap4", "--request", "fork-hostile"); notice != "Fork disclosure: copies [2Jdisks reset\n" {
		t.Fatalf("control characters reached the terminal: %q", notice)
	}
	if _, notice = run(t, "start", "--machine", "machine1", "--request", "start-1"); notice != "" {
		t.Fatal("non-restore action printed a fork disclosure", notice)
	}
}

func TestForkDisclosureFallbackStatesCopiedCredentials(t *testing.T) {
	if got := forkDisclosureNotice([]byte(`{"fork_disclosure":{"version":1,"summary":"\u200b\u001b"}}`)); got != forkDisclosureFallback {
		t.Fatalf("invisible summary hid the fallback: %q", got)
	}
	for _, phrase := range []string{"application data and credentials", "byte for byte", "machine-id", "SSH host keys", "no fork disclosure", "Android forks", "device identifiers", "ADB keys"} {
		if !strings.Contains(forkDisclosureFallback, phrase) {
			t.Fatal("fallback misses", phrase)
		}
	}
	// Format characters and separators cannot reorder or split the notice.
	if got := terminalText("a\u202eb\u200bc\u2028d\u2029e\u009bf\x7fg"); got != "a b c d e f g" {
		t.Fatalf("terminal text %q", got)
	}
	if !forkRestoreAction("snapshot-restore") || !forkRestoreAction("publication-restore") || forkRestoreAction("snapshot-create") || forkRestoreAction("publication-restore-abort") {
		t.Fatal("fork action classification")
	}
}
