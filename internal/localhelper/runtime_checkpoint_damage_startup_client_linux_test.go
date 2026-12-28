package localhelper

import (
	"encoding/json"
	"net/http"
	"os"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var _ damageStartupManager = (*hostruntime.PersistentFleet)(nil)

func TestDamageStartupUnixTransport(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root socket peer fixture")
	}
	in := helperDamageStopRequest(t, sec15Signer(t))
	r := in.Startup
	q := hostruntime.DamageStartupRef{OperationID: r.Status.OperationID, CommandSHA256: r.Status.CommandSHA256}
	for _, kind := range []string{"valid", "restarted", "foreign", "substitution"} {
		t.Run(kind, func(t *testing.T) {
			node := in.Grant.Payload.NodeID
			m := &startupManagerFake{r: r, missing: kind == "restarted"}
			h := &runtimeHandler{manager: m, trust: RuntimeTrust{NodeID: node}}
			if kind == "foreign" {
				node = "foreign"
			}
			var handoffs atomic.Int32
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == checkpointPrefix+"damage-startup-manage" {
					handoffs.Add(1)
					if kind == "substitution" {
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(damageStartupAck{q.CommandSHA256})
						return
					}
				}
				h.ServeHTTP(w, req)
			}))
			got, err := RuntimeDamageStartup(t.Context(), socket, node, q)
			var requests, calls int32
			if kind == "valid" || kind == "substitution" {
				requests = 1
			}
			if kind == "valid" {
				calls = 1
			}
			if handoffs.Load() != requests || (err == nil) != (kind == "valid") || (err == nil && got.SHA256() != r.SHA256()) || (err != nil && got.Version != 0) || m.lookups.Load() != 1 || m.manages.Load() != calls {
				t.Fatal(kind, err, handoffs.Load(), m.lookups.Load(), m.manages.Load())
			}
		})
	}
}
