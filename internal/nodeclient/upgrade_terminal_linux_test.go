package nodeclient

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeTerminalHeartbeat(t *testing.T) {
	pair := upgradeAckFixture().Pending
	want := map[string]string{
		"authorization_sha256": pair.Authorization,
		"plan_sha256":          pair.Plan,
		"receipt_sha256":       strings.Repeat("d", 64),
		"outcome":              "completed",
	}
	completed, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"completed", "non_service", "late_marker", "pending", "malformed",
		"release_absent", "release_ack", "release_deferred", "release_failure", "release_replaced", "release_temp", "release_wrong_ack", "release_wrong_grant", "release_wrong_plan",
		"duplicate", "replaced", "changed_receipt", "missing", "mode", "hardlink", "symlink",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			seen := make(chan json.RawMessage, 2)
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Sequence     int64                      `json:"sequence"`
					Capabilities map[string]json.RawMessage `json:"capabilities"`
				}
				if r.URL.Path != "/v1/nodes/heartbeat" || r.Method != http.MethodPost ||
					json.NewDecoder(r.Body).Decode(&req) != nil || req.Sequence < 1 || req.Sequence > 3 || req.Capabilities == nil {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				seen <- req.Capabilities["service_upgrade"]
				// A normal inventory echo cannot settle the upgrade.
				json.NewEncoder(w).Encode(map[string]any{
					"id": commandTestNode, "sequence": req.Sequence, "state": "Validating", "capabilities": req.Capabilities,
				})
			}))
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			controlled := strings.HasPrefix(name, "release_")
			if controlled {
				raw, err := json.Marshal(pair)
				must(err)
				must(os.WriteFile(marker, raw, 0400))
			} else if name != "late_marker" {
				must(os.WriteFile(marker, completed, 0400))
			}
			c := open()
			if name != "non_service" {
				cfg := c.cfg
				c.Close()
				cfg.ExpectedNodeID = commandTestNode
				client, pending, err := openService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), openClient)
				must(err)
				if pending != controlled {
					t.Fatal("wrong startup selection")
				}
				c = client
			}
			defer c.Close()
			if controlled {
				// Model the consumed grant and first saved sequence after the
				// separate startup exchange. Only a release may enable delivery.
				ack := upgradeAckFixture()
				t.Setenv("INVOCATION_ID", ack.Invocation)
				c.serviceUpgradePending = false
				c.state.Sequence = ack.Sequence
				must(c.save())
				if name == "release_wrong_grant" {
					ack.Pending.Plan = strings.Repeat("e", 64)
				}
				var result error
				switch name {
				case "release_deferred":
					result = &QualificationDeferred{cause: &RequestError{Retryable: true}}
				case "release_failure":
					result = errUpgradeAck
				}
				got := c.finishUpgradeHeartbeat(ack, result)
				if name == "release_wrong_grant" {
					if got != errUpgradeAck {
						t.Fatal("accepted wrong release")
					}
				} else if got != result {
					t.Fatal("lost startup result", got)
				}
				if name == "release_ack" || name == "release_temp" || name == "release_wrong_ack" {
					if name == "release_wrong_ack" {
						ack.Sequence++
					}
					raw, err := json.Marshal(ack)
					must(err)
					must(os.WriteFile(filepath.Join(dir, upgradeAckName), raw, 0400))
					if name == "release_temp" {
						must(os.WriteFile(filepath.Join(dir, upgradeAckTemp), raw, 0400))
					}
				}
				next := completed
				if name == "release_wrong_plan" {
					next = bytes.Replace(completed, []byte(pair.Plan), []byte(strings.Repeat("e", 64)), 1)
				}
				must(os.WriteFile(marker+".new", next, 0400))
				must(os.Rename(marker+".new", marker))
			}
			switch name {
			case "late_marker":
				must(os.WriteFile(marker, completed, 0400))
			case "pending", "malformed", "duplicate", "changed_receipt", "replaced":
				replacement := []byte("{")
				switch name {
				case "pending":
					raw, err := json.Marshal(pair)
					must(err)
					replacement = raw
				case "duplicate":
					replacement = append([]byte(`{"outcome":"completed",`), completed[1:]...)
				case "replaced":
					replacement = completed
				case "changed_receipt":
					replacement = bytes.Replace(completed, []byte(want["receipt_sha256"]), []byte(strings.Repeat("e", 64)), 1)
				}
				must(os.WriteFile(marker+".new", replacement, 0400))
				must(os.Rename(marker+".new", marker))
			case "missing":
				must(os.Remove(marker))
			case "mode":
				must(os.Chmod(marker, 0600))
			case "hardlink":
				must(os.Link(marker, marker+".other"))
			case "symlink":
				must(os.Rename(marker, marker+".other"))
				must(os.Symlink(marker+".other", marker))
			}
			if name == "completed" {
				caps := map[string]any{"padding": strings.Repeat("x", 16080)}
				c.addTerminalReport(t.Context(), commandTestNode, 1, caps)
				if _, ok := caps["service_upgrade"]; ok {
					t.Fatal("optional report exceeded request budget")
				}
			}
			for attempt := range 2 {
				if name == "release_replaced" && attempt == 1 {
					must(os.WriteFile(marker+".new", completed, 0400))
					must(os.Rename(marker+".new", marker))
				}
				must(c.Heartbeat(t.Context()))
				var raw json.RawMessage
				select {
				case raw = <-seen:
				default:
					t.Fatal("terminal handling suppressed ordinary heartbeat")
				}
				if name != "completed" && name != "release_ack" && name != "release_absent" && name != "release_deferred" && !(name == "release_replaced" && attempt == 0) {
					if raw != nil {
						t.Fatal("advertised an unverified terminal marker")
					}
					continue
				}
				var got map[string]string
				must(json.Unmarshal(raw, &got))
				if !maps.Equal(got, want) {
					t.Fatal("wrong terminal fields")
				}
				after, err := os.ReadFile(marker)
				must(err)
				if !bytes.Equal(after, completed) {
					t.Fatal("inventory echo changed the terminal marker")
				}
			}
		})
	}
}
