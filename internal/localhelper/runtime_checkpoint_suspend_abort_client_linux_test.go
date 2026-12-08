package localhelper

import (
	"context"
	"encoding/json"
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

// rv982 review: over the real Unix transport, the node's lookup client
// accepts only a reply that binds its command and is self-consistent: a
// receipt comes with its intent and binds the command, and found matches the
// presence of the receipt.
func TestSuspendAbortLookupClientBindsReply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	c := helperSuspendAbortCommand()
	receipt := helperSuspendAbortResult(c, c.IssuedAt.Add(time.Second))
	if !receipt.ValidFor(c) {
		t.Fatal("receipt fixture")
	}
	foreign := receipt
	foreign.ClockSync = hostruntime.SuspendAbortClockNotNeeded
	for _, tc := range []struct {
		name  string
		reply RuntimeSuspendAbortLookupReply
		ok    bool
	}{
		{"receipt", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: true, Intent: true, Result: &receipt}, true},
		{"intent_without_result", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Intent: true}, true},
		{"absent", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256()}, true},
		{"receipt_without_intent", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: true, Result: &receipt}, false},
		{"unbound_receipt", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: true, Intent: true, Result: &foreign}, false},
		{"result_not_found", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Intent: true, Result: &receipt}, false},
		{"found_without_result", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: true, Intent: true}, false},
		{"other_command", RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: strings.Repeat("a", 64)}, false},
		{"version", RuntimeSuspendAbortLookupReply{Version: 2, CommandSHA256: c.SHA256()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "helper.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != checkpointPrefix+"suspend-abort-lookup" {
					http.Error(w, "route", 404)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(tc.reply)
			}))
			server.Listener.Close()
			server.Listener = listener
			server.Start()
			defer server.Close()
			out, err := RuntimeSuspendAbortLookup(context.Background(), socket, c)
			if tc.ok != (err == nil) {
				t.Fatalf("ok=%v err=%v", tc.ok, err)
			}
			if tc.ok && (out.Found != tc.reply.Found || out.Intent != tc.reply.Intent) {
				t.Fatalf("%+v", out)
			}
		})
	}
}
