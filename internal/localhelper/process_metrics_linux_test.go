//go:build linux

package localhelper

import (
	"context"
	"net/http"
	"os"
	"testing"
)

// The node reads the helper's process metrics over the UID-checked socket. A
// REV_S3 helper does not know the route and answers it like any unknown GET
// (400, "invalid probe request"); the node gets an error, which it reports as
// unknown. A reply with fields the node does not know is refused (OPS-10).
func TestProcessMetricsOverSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ProcessMetricsOf expects a root helper peer")
	}
	socket := fakeUnixHelper(t, http.HandlerFunc(serveProcessMetrics))
	got, err := ProcessMetricsOf(context.Background(), socket)
	if err != nil || !got.Valid() || got.OpenFDs <= 0 {
		t.Fatalf("%+v %v", got, err)
	}
	revS3 := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid probe request", http.StatusBadRequest)
	}))
	if _, err := ProcessMetricsOf(context.Background(), revS3); err == nil {
		t.Fatal("REV_S3 helper reply accepted")
	}
	extra := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"version":1,"scope":"helper_process","started_at":"2026-01-01T00:00:00Z","open_fds":1,"max_fds":2,"goroutines":3,"launch":{},"path":"/srv"}`))
	}))
	if _, err := ProcessMetricsOf(context.Background(), extra); err == nil {
		t.Fatal("unknown field accepted")
	}
	invalid := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"version":2,"scope":"helper_process","started_at":"2026-01-01T00:00:00Z","open_fds":1,"max_fds":2,"goroutines":3,"launch":{}}`))
	}))
	if _, err := ProcessMetricsOf(context.Background(), invalid); err == nil {
		t.Fatal("version 2 reply accepted")
	}
}
