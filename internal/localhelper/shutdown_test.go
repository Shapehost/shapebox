//go:build linux

package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShutdownWaitsForCanceledSmokeCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket ownership required")
	}
	uid := uint32(os.Getuid())
	path := filepath.Join(t.TempDir(), "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	cleaning := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveWithSmoke(ctx, Config{SocketPath: path, AllowedUID: &uid, SocketGID: uint32(os.Getgid())}, func(context.Context) (installer.Snapshot, error) { return installer.Snapshot{}, nil }, func(ctx context.Context, _ string) (hostruntime.Receipt, error) {
			close(entered)
			<-ctx.Done()
			close(cleaning)
			<-release
			return hostruntime.Receipt{Evidence: hostruntime.Evidence{CleanupVerified: true}}, nil
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, e := os.Lstat(path)
		if e == nil && st.Mode().Perm() == 0660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket did not start")
		}
		time.Sleep(time.Millisecond)
	}
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		r, _ := http.NewRequest(http.MethodPost, "http://helper/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
		r.Header.Set("Content-Type", "application/json")
		response, e := unixHTTP(path).Do(r)
		if e == nil {
			response.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("smoke did not enter")
	}
	second, e := http.NewRequest(http.MethodPost, "http://helper/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
	if e != nil {
		t.Fatal(e)
	}
	second.Header.Set("Content-Type", "application/json")
	response, e := unixHTTP(path).Do(second)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("concurrent smoke status=%d", response.StatusCode)
	}
	cancel()
	select {
	case <-cleaning:
	case <-time.After(time.Second):
		t.Fatal("smoke was not canceled")
	}
	// Hold cleanup longer than the former five-second shutdown grace.
	select {
	case e := <-done:
		close(release)
		t.Fatalf("server returned before cleanup: %v", e)
	case <-time.After(5200 * time.Millisecond):
	}
	close(release)
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not finish after cleanup")
	}
	<-requestDone
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("owned socket retained", e)
	}
}
