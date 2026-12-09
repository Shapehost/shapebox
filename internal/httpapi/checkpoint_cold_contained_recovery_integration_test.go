//go:build integration

package httpapi

import (
	"github.com/shapehost/shapebox/internal/auth"
	"net/http"
	"strings"
	"testing"
)

func TestCheckpointColdContainedRecoveryHTTPAuthority(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/checkpoint-cold-recover-contained"
	for _, tc := range []struct {
		name, origin, csrf, body string
		cookie                   bool
		want                     int
	}{
		{"anonymous", f.server.URL, auth.CSRF(f.token), `{"key":"recover","acknowledge_target_data_loss":true,"acknowledge_termination":true}`, false, 401},
		{"foreign-origin", "https://foreign.example", auth.CSRF(f.token), `{"key":"recover","acknowledge_target_data_loss":true,"acknowledge_termination":true}`, true, 403},
		{"csrf", f.server.URL, "wrong", `{"key":"recover","acknowledge_target_data_loss":true,"acknowledge_termination":true}`, true, 403},
		{"unknown-field", f.server.URL, auth.CSRF(f.token), `{"key":"recover","acknowledge_target_data_loss":true,"acknowledge_termination":true,"force":true}`, true, 400},
		{"missing-ack", f.server.URL, auth.CSRF(f.token), `{"key":"recover"}`, true, 400},
		{"running-not-cold", f.server.URL, auth.CSRF(f.token), `{"key":"recover","acknowledge_target_data_loss":true,"acknowledge_termination":true}`, true, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := http.NewRequest("POST", f.server.URL+path, strings.NewReader(tc.body))
			if e != nil {
				t.Fatal(e)
			}
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", tc.csrf)
			if tc.cookie {
				r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
			}
			response, e := http.DefaultClient.Do(r)
			if e != nil {
				t.Fatal(e)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("status %d want %d", response.StatusCode, tc.want)
			}
		})
	}
	var count int
	if e := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM operations WHERE action='machine.checkpoint.cold-recover-contained'`).Scan(&count); e != nil || count != 0 {
		t.Fatal("denied request mutated authority", count, e)
	}
}
