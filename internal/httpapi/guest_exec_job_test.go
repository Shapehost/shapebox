package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestExecJobRoutesShapeBoundsAndPrivacyBeforeStore(t *testing.T) {
	// A store without a database: any request that reached it would fail with
	// 503, so every 4xx below is decided before database work.
	h := &Handler{machines: machines.NewStore(nil)}
	base := "/v1/projects/" + strings.Repeat("a", 32) + "/machines/" + strings.Repeat("b", 32) + "/exec-jobs"
	job := base + "/" + strings.Repeat("c", 32)
	call := func(method, path, body string) (*httptest.ResponseRecorder, bool) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		return w, h.guestExecJobRequest(w, r, "user")
	}
	for _, c := range []struct {
		method, path, body string
		code               int
	}{
		{"POST", base, `{"key":"k","argv":["/bin/true"],"cwd":"/","max_runtime_ms":1000,"tail_bytes":1,"timeout_ms":1}`, 400},
		{"POST", base, `{"key":"k","argv":["/bin/true"]} {}`, 400},
		{"POST", base, `{"key":"k","argv":["/bin/` + strings.Repeat("x", 70000) + `"]}`, 400},
		{"POST", job + "/cancel", `{"force":true}`, 400},
		{"PUT", base, `{}`, 405},
		{"DELETE", job, ``, 405},
		{"GET", job + "/cancel", ``, 405},
		{"POST", job + "/other", `{}`, 404},
	} {
		w, handled := call(c.method, c.path, c.body)
		if !handled || w.Code != c.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: handled=%v %d %s", c.method, c.path, handled, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "/bin/") {
			t.Fatal("request body echoed")
		}
	}
	// Other machine routes are not claimed.
	if _, handled := call("POST", "/v1/projects/p/machines/m/exec", `{}`); handled {
		t.Fatal("bounded exec route claimed by the job dispatcher")
	}
	if _, handled := call("GET", "/v1/projects/p/machines/m/exec-jobs-other/x", ``); handled {
		t.Fatal("prefix-similar route claimed")
	}
}

func TestExecJobRoutesAreRateLimited(t *testing.T) {
	// Browser: an unrecognized session is charged per client before any
	// database work, like every route.
	h, db, _ := limitedHandler(t, smallLimits(), loopbackConfig())
	forged, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/projects/" + strings.Repeat("a", 32) + "/machines/" + strings.Repeat("b", 32) + "/exec-jobs/" + strings.Repeat("c", 32)
	for i := 0; i < 5; i++ {
		serve(h, browserRequest("GET", path, "192.0.2.7:1", forged))
	}
	reached := db.n.Load()
	refusal(t, serve(h, browserRequest("GET", path, "192.0.2.7:1", forged)), "client")
	if db.n.Load() != reached {
		t.Fatal("refused job poll reached the database")
	}
	// Node: job routes share the per-node bucket.
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.test", DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	n, _, _ := limitedHandler(t, smallLimits(), cfg, enrollment.NewStore(nil, nil))
	leaf := nodeLeaf("node-a")
	for _, p := range []string{"/v1/nodes/exec-jobs/next", "/v1/nodes/exec-jobs/authorize", "/v1/nodes/exec-jobs/report", "/v1/nodes/exec-jobs/next"} {
		if w := serve(n, nodeRequest(p, leaf)); w.Code == 429 {
			t.Fatal("node burst refused early", p)
		}
	}
	w := serve(n, nodeRequest("/v1/nodes/exec-jobs/report", leaf))
	var body struct{ Error, Scope string }
	if w.Code != http.StatusTooManyRequests || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Scope != "node" {
		t.Fatalf("node job route not charged: %d %s", w.Code, w.Body.String())
	}
	if !isMachineRoute("/v1/nodes/exec-jobs/next") || !isMachineRoute("/v1/nodes/exec-jobs/authorize") || !isMachineRoute("/v1/nodes/exec-jobs/report") || isMachineRoute("/v1/nodes/exec-jobs/other") {
		t.Fatal("node job route classification")
	}
}
