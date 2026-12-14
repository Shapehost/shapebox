//go:build integration

package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestPoolOperatorPlatformScopeAndTicketBinding(t *testing.T) {
	f := newAuthzFixture(t)
	call := func(who authzSession, method, path, body string) authzResult {
		t.Helper()
		return f.do(t, f.request(authzRoute{Method: method, Path: path, Body: body}, authzValues{}, who.token))
	}
	const issue = `{"pool":"other","key":"second-pool","ttl_seconds":60}`
	const path = "/v1/node-enrollments"
	ticket := call(f.admin, "POST", path, issue)
	var got struct {
		ID, Pool, Token string
		Available       bool `json:"token_available"`
	}
	if ticket.status != 200 || json.Unmarshal([]byte(ticket.body), &got) != nil || got.Pool != "other" || got.ID == "" || got.Token == "" || !got.Available {
		t.Fatal("missing initial pool-bound ticket")
	}
	replay := call(f.admin, "POST", path, issue)
	var again struct {
		ID, Token string
		Available *bool `json:"token_available"`
	}
	if replay.status != 200 || json.Unmarshal([]byte(replay.body), &again) != nil || again.ID != got.ID || again.Token != "" || again.Available == nil || *again.Available {
		t.Fatal("ticket replay exposed a credential or changed identity")
	}
	if changed := call(f.admin, "POST", path, `{"pool":"lab","key":"second-pool","ttl_seconds":60}`); changed.status != 409 || changed.code() != "conflict" {
		t.Fatal("ticket retargeted to a different pool", changed.status)
	}
	_, csr, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"token": got.Token, "csr_pem": string(csr)})
	if err != nil {
		t.Fatal(err)
	}
	redeemed := f.do(t, authzRequest{method: "POST", path: path + "/redeem", contentType: "application/json", body: string(body)})
	var identity struct {
		Node string `json:"node_id"`
		Pool string
	}
	if redeemed.status != 200 || json.Unmarshal([]byte(redeemed.body), &identity) != nil || identity.Pool != "other" || identity.Node == "" {
		t.Fatal("unexpected redemption scope", redeemed.status)
	}
	list := call(f.admin, "GET", "/v1/nodes?limit=10", "")
	var page struct{ Nodes []enrollment.Node }
	if list.status != 200 || json.Unmarshal([]byte(list.body), &page) != nil {
		t.Fatal("platform inventory unavailable")
	}
	pools := map[string]string{}
	for _, node := range page.Nodes {
		pools[node.ID] = node.Pool
	}
	if pools[identity.Node] != "other" || pools["node-a"] != "lab" {
		t.Fatal("missing global inventory scope")
	}
	if bad := call(f.admin, "GET", "/v1/nodes?limit=10&pool=lab", ""); bad.status != 400 {
		t.Fatal("unsupported filter silently accepted", bad.status)
	}
	for _, node := range []string{"node-a", identity.Node} {
		prefix := "/v1/nodes/" + node
		result := call(f.admin, "GET", prefix+"/maintenance-plan", "")
		var plan machines.NodeMaintenancePlan
		if result.status != 200 || json.Unmarshal([]byte(result.body), &plan) != nil || plan.NodeID != node || plan.Pool != pools[node] {
			t.Fatal("wrong node or pool in plan", result.status)
		}
		if node == identity.Node && (!plan.Cordoned || plan.HeartbeatCurrent || plan.Upgrade.Allowed) {
			t.Fatal("fresh enrollment treated as ready")
		}
		for _, person := range []authzSession{f.owner, f.foreign} {
			for _, denied := range []authzResult{
				call(person, "GET", prefix+"/maintenance-plan", ""),
				call(person, "POST", prefix+"/maintenance-mode", `{"from":"active","to":"draining"}`),
				call(person, "POST", path, issue),
			} {
				if denied.status != 403 || denied.code() != "unauthorized" {
					t.Fatal("project ownership crossed into platform authority", denied.status, denied.code())
				}
			}
		}
	}
}
