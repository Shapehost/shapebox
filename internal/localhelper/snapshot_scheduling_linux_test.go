package localhelper

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotSchedulingRefusesMalformedHelperReply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root helper peer")
	}
	command := snapshotFixtureCommand(runtimeObservation())
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		deferSource bool
	}{
		{"redirect", 302, "", false},
		{"lost", 0, "", true},
		{"truncated", 200, "{", true},
		{"oversize", 200, strings.Repeat("x", responseLimit+1), false},
		{"conflict", 409, "unavailable", true},
		{"forbidden", 403, "forbidden", false},
		{"wrong binding", 200, "{}", false},
		{"bad JSON", 200, "{", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "s")
			ln, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 0 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
					return
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/other")
				}
				if tc.name == "truncated" {
					w.Header().Set("Content-Length", "40")
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			}))
			server.Listener.Close()
			server.Listener = ln
			server.Start()
			defer server.Close()
			ctx := context.Background()
			if tc.name == "conflict" {
				err := helperRequest(ctx, socket, 17, time.Second, "GET", "/test", nil, nil)
				if err == nil || errors.Is(snapshotRequestFailure(err), hostruntime.ErrSnapshotUnavailable) {
					t.Fatal("untrusted peer allowed deferral")
				}
			}
			_, _, lookup := RuntimeSnapshotLookup(ctx, socket, command)
			_, send := RuntimeSnapshot(ctx, socket, RuntimeSnapshotRequest{Command: command})
			for _, err := range []error{lookup, send} {
				if err == nil || errors.Is(err, hostruntime.ErrSnapshotUnavailable) != tc.deferSource {
					t.Fatalf("unexpected scheduling decision: %v", err)
				}
			}
		})
	}
}
