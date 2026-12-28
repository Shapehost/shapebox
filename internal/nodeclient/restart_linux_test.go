package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestInstalledRestartHeartbeat(t *testing.T) {
	for _, name := range []string{"ordinary", "non_service", "no_invocation", "zero_invocation", "changed_invocation", "late_marker", "orphan", "temp", "failed_probe", "lost_reply", "terminal"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			id := strings.Repeat("a", 32)
			t.Setenv("INVOCATION_ID", id)
			if name == "no_invocation" {
				t.Setenv("INVOCATION_ID", "")
			}
			if name == "zero_invocation" {
				t.Setenv("INVOCATION_ID", strings.Repeat("0", 32))
			}
			seen := make(chan json.RawMessage, 2)
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in struct {
					Sequence     int64           `json:"sequence"`
					Capabilities json.RawMessage `json:"capabilities"`
				}
				if r.URL.Path != "/v1/nodes/heartbeat" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&in) != nil {
					http.Error(w, "unexpected request", 400)
					return
				}
				seen <- in.Capabilities
				if name == "lost_reply" && in.Sequence == 1 {
					http.Error(w, "unavailable", 503)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"id": commandTestNode, "sequence": in.Sequence, "state": "Validating", "linux_smoke_current": true})
			}))
			c := open()
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			if name == "terminal" {
				pair := upgradeAckFixture().Pending
				raw, err := json.Marshal(map[string]string{"authorization_sha256": pair.Authorization, "plan_sha256": pair.Plan, "receipt_sha256": strings.Repeat("d", 64), "outcome": "completed"})
				must(err)
				must(os.WriteFile(marker, raw, 0400))
			}
			if name != "non_service" {
				cfg := c.cfg
				c.Close()
				cfg.ExpectedNodeID = commandTestNode
				client, pending, err := openService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), openClient)
				must(err)
				if pending {
					t.Fatal("unexpected pending startup")
				}
				c = client
			}
			defer c.Close()
			switch name {
			case "changed_invocation":
				t.Setenv("INVOCATION_ID", strings.Repeat("b", 32))
			case "late_marker":
				must(os.WriteFile(marker, []byte("{}"), 0400))
			case "orphan":
				must(os.WriteFile(filepath.Join(dir, upgradeAckName), nil, 0400))
			case "temp":
				must(os.Symlink("missing", filepath.Join(dir, upgradeAckTemp)))
			}
			c.cfg.AutoQualification = true
			c.cfg.HelperSocket = "/fixture"
			g := testQualificationObservation()
			c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
			fail := name == "failed_probe"
			c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
				if fail {
					return g, errors.New("probe failed")
				}
				return g, nil
			}, func(context.Context, string, string) (hostruntime.Receipt, error) {
				return hostruntime.Receipt{}, errors.New("unexpected smoke")
			})
			for i := range 2 {
				err := c.Heartbeat(t.Context())
				if i == 0 && (name == "lost_reply" || name == "failed_probe") && err == nil {
					t.Fatal("expected failure")
				}
				fail = false
				select {
				case raw := <-seen:
					var fields map[string]json.RawMessage
					must(json.Unmarshal(raw, &fields))
					generation, invocation, ok := upgradegrant.ParseRollbackCapabilities(raw)
					if i == 0 && (name == "ordinary" || name == "lost_reply") {
						if !ok || generation != g.SHA256 || invocation != id {
							t.Fatal("missing installed restart evidence")
						}
					} else if _, exists := fields["service_invocation_id"]; exists || ok {
						t.Fatal("unexpected restart evidence")
					}
					if _, exists := fields["service_upgrade"]; exists != (name == "terminal") {
						t.Fatal("changed upgrade reporting")
					}
				default:
					t.Fatal("missing heartbeat", err)
				}
			}
			if name == "ordinary" || name == "lost_reply" {
				for _, file := range []string{marker, filepath.Join(dir, upgradeAckName), filepath.Join(dir, upgradeAckTemp)} {
					if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("unexpected marker or acknowledgement")
					}
				}
			}
		})
	}
}
