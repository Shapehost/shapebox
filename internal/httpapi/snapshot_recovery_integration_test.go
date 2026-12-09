//go:build integration

package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestSnapshotRecoveryHTTPProjectIsolation(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	token, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.IssueBootstrap(ctx, token, time.Minute); e != nil {
		t.Fatal(e)
	}
	admin, e := svc.RedeemBootstrap(ctx, token, "recovery-admin@example.test", "long recovery test password", "Lab")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := svc.Projects(ctx, admin.SessionToken)
	if e != nil || len(projects) != 1 {
		t.Fatal(e)
	}
	project := projects[0].ID
	if _, e = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) SELECT 'recovery-viewer','recovery-viewer@example.test',password_hash FROM auth_users WHERE id=$1`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'recovery-viewer','viewer')`, project); e != nil {
		t.Fatal(e)
	}
	viewer, e := svc.Login(ctx, "recovery-viewer@example.test", "long recovery test password")
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	h, e := NewWithMachines(svc, config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}, nil, machines.NewStore(db))
	if e != nil {
		t.Fatal(e)
	}
	server.Config.Handler = h
	server.StartTLS()
	defer server.Close()
	for _, test := range []struct {
		project, session string
		status           int
	}{{project, "", 401}, {project, viewer.SessionToken, 403}, {"foreign-project", admin.SessionToken, 403}, {project, admin.SessionToken, 200}} {
		r, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/projects/"+test.project+"/snapshot-recovery", nil)
		if e != nil {
			t.Fatal(e)
		}
		if test.session != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: test.session})
		}
		response, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatal("project response", test.project, response.StatusCode, test.status)
		}
		if test.status == 200 && response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("recovery response cacheable")
		}
	}
}
