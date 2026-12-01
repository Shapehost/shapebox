package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/enrollment"
)

// REV_S5 ships the CKP-12 node report without its control-plane route
// (no migration 0074, store or route). This pins what the release's control
// plane answers the node's best-effort report, which the node only logs:
//   - the path is not a node route, so it is never charged to the node's own
//     bucket and never reaches node authentication or the database;
//   - the Origin-less POST is refused 403 invalid_origin before any route
//     work (never node_revoked, so the node never records a revocation);
//   - repeated reports exhaust only the reporting address's anonymous
//     browser bucket (then 429 rate_limited), while the node's own routes
//     stay admitted.
func TestCheckpointResumeFailureReportIsUnroutedOnThisRelease(t *testing.T) {
	const path = "/v1/nodes/checkpoints/resume-failure"
	if isMachineRoute(path) || isNodeCheckpointRoute(path) || isNodeSocketRoute(path) || isRedeemRoute(path) {
		t.Fatal("the CKP-12 report route is routed on this release")
	}
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.test", DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	limits := smallLimits()
	h, db, _ := limitedHandler(t, limits, cfg, enrollment.NewStore(nil, nil))
	a := nodeLeaf("node-a")
	if nodeLimited(nodeRequest(path, a)) {
		t.Fatal("the report is charged as a node route")
	}
	before := db.n.Load()
	codes := map[int]int{}
	for i := 0; i < int(limits.Client.Burst)+3; i++ {
		w := serve(h, nodeRequest(path, a))
		var body struct{ Error string }
		if json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatal("untyped refusal", w.Code, w.Body.String())
		}
		switch {
		case w.Code == 403 && body.Error == "invalid_origin":
		case w.Code == 429 && body.Error == "rate_limited":
		default:
			t.Fatal("unexpected answer to the unrouted report", w.Code, w.Body.String())
		}
		codes[w.Code]++
	}
	if codes[403] != int(limits.Client.Burst) || codes[429] != 3 {
		t.Fatal("answers", codes)
	}
	if db.n.Load() != before {
		t.Fatal("the unrouted report reached the database")
	}
	if h.limits.nodes.Len() != 0 {
		t.Fatal("the unrouted report was charged to the node's bucket")
	}
	// The node's own routes are unaffected by the exhausted browser bucket.
	if w := serve(h, nodeRequest("/v1/nodes/commands/lifecycle-priority", a)); w.Code != 404 {
		t.Fatal("node route refused after unrouted reports", w.Code, w.Body.String())
	}
}
