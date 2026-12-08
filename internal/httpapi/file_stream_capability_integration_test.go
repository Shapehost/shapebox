//go:build integration

package httpapi

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"net/http"
	"strings"
	"testing"
)

func TestFileStreamSessionAndLoginCapability(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			f := newEventFixture(t)
			if enabled {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				broker := filestreamrelay.New(ctx)
				f.handler.fileStreamBroker = broker
			}
			for _, login := range []bool{false, true} {
				method, path, body := http.MethodGet, "/v1/session", ""
				if login {
					method, path, body = http.MethodPost, "/v1/login", `{"email":"events-http@example.test","password":"long HTTP events password"}`
				}
				req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if login {
					req.Header.Set("Origin", f.server.URL)
					req.Header.Set("Content-Type", "application/json")
				} else {
					req.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
				}
				response, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				var result struct {
					Enabled *bool `json:"file_stream_enabled"`
				}
				err = json.NewDecoder(response.Body).Decode(&result)
				response.Body.Close()
				if response.StatusCode != 200 || err != nil || result.Enabled == nil || *result.Enabled != enabled {
					t.Fatalf("incorrect capability on %s: HTTP %d", path, response.StatusCode)
				}
			}
		})
	}
}
