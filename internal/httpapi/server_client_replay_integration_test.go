//go:build integration

package httpapi

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

func TestSharedBudgetAcrossSessionsProjectsAndRoutes(t *testing.T) {
	db, ctx := httpDatabase(t)
	token := sharedUsers(t, db, "first@example.test")[0]
	svc := auth.NewService(db)
	second, err := svc.Login(ctx, "first@example.test", "shared limits password")
	if err != nil {
		t.Fatal(err)
	}
	rate := ratelimit.Rate{Burst: 1, PerSecond: 0.001}
	first := sharedProcess(t, db, rate, rate)
	fresh := sharedProcess(t, samePool(t, db), rate, rate)
	// Target validation may refuse these requests after the shared charge.
	for _, paths := range [][2]string{
		{"/v1/projects/p-1/machines/m-1/start", "/v1/projects/p-2/machines"},
		{"/v1/projects/p-1/machines/m-1/terminals/t-1/tickets", "/v1/projects/p-2/machines/m-2/desktops/d-1/tickets"},
	} {
		before := first.shared.Calls()
		w := sharedPost(first, token, paths[0], `{}`)
		if first.shared.Calls() != before+1 || w.Code == 429 || w.Code >= 500 {
			t.Fatal("first charge", paths[0], w.Code)
		}
		w = sharedPost(fresh, second.SessionToken, paths[1], `{}`)
		seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
		var body map[string]string
		if w.Code != 429 || err != nil || seconds < 1 || seconds > 1000 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 2 || body["error"] != "rate_limited" || body["scope"] != "user" {
			t.Fatal("shared refusal", paths[1], w.Code, seconds, body)
		}
	}
	p, err := svc.Authenticate(ctx, second.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, p.SessionID); err != nil {
		t.Fatal(err)
	}
	before := fresh.shared.Calls()
	w := sharedPost(fresh, second.SessionToken, "/v1/projects/p-2/machines", `{}`)
	if w.Code != 401 || fresh.shared.Calls() != before || w.Header().Get("Retry-After") != "" {
		t.Fatal("expired session reached shared budget", w.Code)
	}
}
