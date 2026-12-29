package localhelper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var _ runtimeDamageStopper = (*hostruntime.PersistentFleet)(nil)

func TestDamageStopUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	signer := sec15Signer(t)
	for _, kind := range []string{"valid", "authority", "unsupported", "digest", "stop"} {
		t.Run(kind, func(t *testing.T) {
			in := helperDamageStopRequest(t, signer)
			h := &runtimeHandler{manager: &damageStopFake{}, trust: RuntimeTrust{NodeID: in.Grant.Payload.NodeID, PublicKey: signer.PublicKey()}}
			if kind == "authority" {
				h.trust.PublicKey = sec15Signer(t).PublicKey()
			}
			var requests atomic.Int32
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) != 1 || r.URL.Path != checkpointPrefix+"damage-stop" || kind == "unsupported" {
					http.NotFound(w, r)
					return
				}
				if kind != "digest" && kind != "stop" {
					h.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				var out damageStopReply
				if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || !out.matches(in) {
					t.Error("expected bound reply before substitution")
					w.WriteHeader(500)
					return
				}
				if kind == "digest" {
					out.StartupSHA256 = strings.Repeat("0", 64)
				} else {
					out.Status.Shutdown.StopOperationID = strings.Repeat("ef", 16)
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(out)
			}))
			v, err := RuntimeDamageStop(context.Background(), socket, in.Startup, in.Grant, in.StopOperationID)
			if requests.Load() != 1 || (err == nil) != (kind == "valid") || (err == nil && !in.Startup.MatchesRuntimeObservation(v)) || (err != nil && v.State != "") {
				t.Fatal(requests.Load(), v.State, err)
			}
		})
	}
}
