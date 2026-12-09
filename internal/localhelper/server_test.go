//go:build linux

package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/installer"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func startTestServer(t *testing.T, uid uint32) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("socket ownership test requires root")
	}
	path := filepath.Join(t.TempDir(), "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, Config{SocketPath: path, AllowedUID: &uid, SocketGID: uint32(os.Getgid())}, func(context.Context) (installer.Snapshot, error) { return installer.Snapshot{}, nil })
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, e := os.Lstat(path)
		if e == nil && st.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("socket did not start")
		}
		time.Sleep(time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(time.Second):
			t.Error("shutdown timeout")
		}
	})
	return path, cancel, done
}
func unixHTTP(path string) *http.Client {
	return &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
}
func TestPeerCredentialAndStrictRequests(t *testing.T) {
	path, _, _ := startTestServer(t, uint32(os.Getuid()))
	client := unixHTTP(path)
	for _, tc := range []struct {
		method, path string
		status       int
	}{{"GET", "/v1/probe", 200}, {"GET", "/v1/probe?path=/etc/shadow", 400}, {"GET", "/v1/probe?", 400}, {"POST", "/v1/probe", 400}, {"GET", "/unknown", 400}} {
		req, e := http.NewRequest(tc.method, "http://helper"+tc.path, nil)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: %d", tc.path, resp.StatusCode)
		}
	}
	denied, _, _ := startTestServer(t, uint32(os.Getuid()+1))
	resp, e := unixHTTP(denied).Get("http://helper/v1/probe")
	if e == nil {
		resp.Body.Close()
		t.Fatal("different UID was admitted")
	}
}
func TestCleanupPreservesReplacement(t *testing.T) {
	path, cancel, done := startTestServer(t, uint32(os.Getuid()))
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown timeout")
	}
	b, e := os.ReadFile(path)
	if e != nil || string(b) != "foreign" {
		t.Fatal("replacement removed", e)
	}
}
func TestExistingLeafRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing")
	if e := os.WriteFile(path, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	uid := uint32(os.Getuid())
	e := serve(context.Background(), Config{SocketPath: path, AllowedUID: &uid}, nil)
	if e == nil {
		t.Fatal("adopted existing leaf")
	}
}
func TestTrustedPathRejectsSymlinkAndWritableAncestor(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config")
	if e := os.WriteFile(file, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	if trustedPath(link, false) == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Chmod(dir, 0777); e != nil {
		t.Fatal(e)
	}
	if trustedPath(file, false) == nil {
		t.Fatal("writable ancestor accepted")
	}
}
