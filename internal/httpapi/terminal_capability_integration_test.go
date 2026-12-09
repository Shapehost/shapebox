//go:build integration

package httpapi

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"net/http"
	"testing"
)

func TestSessionExposesActualTerminalCapability(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			f := newEventFixture(t)
			if enabled {
				broker := terminalrelay.New(context.Background())
				defer broker.Close()
				f.handler.terminalBroker = broker
			}
			request, err := http.NewRequest(http.MethodGet, f.server.URL+"/v1/session", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
			response, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			var body struct {
				Enabled *bool `json:"terminal_relay_enabled"`
			}
			if response.StatusCode != 200 || json.NewDecoder(response.Body).Decode(&body) != nil || body.Enabled == nil || *body.Enabled != enabled {
				t.Fatal("incorrect terminal capability")
			}
		})
	}
}
