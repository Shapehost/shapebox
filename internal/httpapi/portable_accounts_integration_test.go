//go:build integration

package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

// A project role belongs to one project. Removing it must preserve the
// account's other authority. Disabling the account ends both sessions.
func TestPortableAccountsLocalMembershipAndDisable(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, bootstrap, time.Minute); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.RedeemBootstrap(ctx, bootstrap, "admin@example.test", policyPassword, "Administration")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(svc, config.Config{Listen: "127.0.0.1:443", ExternalOrigin: policyOrigin, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key"})
	if err != nil {
		t.Fatal(err)
	}
	f := policyFixture{t: t, svc: svc, h: handler.(*Handler)}
	if f.h.oidc != nil {
		t.Fatal("unexpected identity provider")
	}
	provision := func(key, action string, spec auth.ProvisionSpec, password string) auth.ProvisionReceipt {
		t.Helper()
		r, e := svc.Provision(ctx, admin.SessionToken, strings.Repeat(key, 32), action, spec, password)
		if e != nil {
			t.Fatal(action, e)
		}
		return r
	}
	const email = "member@example.test"
	user := provision("1", "user.create", auth.ProvisionSpec{Email: email}, policyPassword).UserID
	a := provision("2", "project.create", auth.ProvisionSpec{OwnerID: user, Name: "Alpha"}, "").ProjectID
	b := provision("3", "project.create", auth.ProvisionSpec{OwnerID: admin.User.ID, Name: "Beta"}, "").ProjectID
	grant := auth.ProvisionSpec{UserID: user, ProjectID: b, Role: "admin"}
	first := provision("4", "member.set", grant, "")
	sessions := []*http.Cookie{f.sessionFrom(f.passwordLogin(email)), f.sessionFrom(f.passwordLogin(email))}
	if sessions[0] == nil || sessions[1] == nil || sessions[0].Value == sessions[1].Value {
		t.Fatal("expected independent local sessions")
	}
	check := func(wantBeta bool) {
		t.Helper()
		for _, session := range sessions {
			w := f.do("GET", "/v1/projects", "", session)
			var body struct {
				Projects []auth.Project `json:"projects"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatal("project read", w.Code)
			}
			roles := map[string]string{}
			for _, p := range body.Projects {
				roles[p.ID] = p.Role
			}
			if roles[a] != "owner" || (wantBeta && (len(body.Projects) != 2 || roles[b] != "admin")) || (!wantBeta && len(body.Projects) != 1) {
				t.Fatal("unexpected project scope", roles)
			}
			if w = f.do("GET", "/v1/admin/projects/"+b+"/members", "", session); w.Code != 401 {
				t.Fatal("local role gained platform inventory", w.Code)
			}
		}
	}
	check(true)
	provision("5", "member.remove", auth.ProvisionSpec{UserID: user, ProjectID: b}, "")
	check(false)
	if replay := provision("4", "member.set", grant, ""); replay.ID != first.ID {
		t.Fatal("lost membership receipt")
	}
	check(false)
	disable := auth.ProvisionSpec{UserID: user}
	if _, err = svc.Provision(ctx, admin.SessionToken, strings.Repeat("6", 32), "user.disable", disable, ""); !errors.Is(err, auth.ErrProvisionConflict) {
		t.Fatal("disabled sole owner", err)
	}
	check(false)
	wrong := f.do("POST", "/v1/login", `{"email":"member@example.test","password":"incorrect password value"}`, nil)
	provision("7", "member.set", auth.ProvisionSpec{UserID: admin.User.ID, ProjectID: a, Role: "owner"}, "")
	provision("8", "user.disable", disable, "")
	for _, session := range sessions {
		if w := f.do("GET", "/v1/projects", "", session); w.Code != 401 {
			t.Fatal("disabled session retained access", w.Code)
		}
	}
	// Compare public responses only. This does not measure login timing.
	if wrong.Code != 401 || f.sessionFrom(wrong) != nil {
		t.Fatal("wrong password accepted", wrong.Code)
	}
	for _, address := range []string{email, "absent@example.test"} {
		w := f.passwordLogin(address)
		if w.Code != wrong.Code || w.Body.String() != wrong.Body.String() || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("login refusal disclosed account state", w.Code)
		}
	}
}
