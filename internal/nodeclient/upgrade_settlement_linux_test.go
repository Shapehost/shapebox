package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use one installed service and one mTLS endpoint across retries. A prior
// confirmation must never leak into a later response.
func TestUpgradeSettlementHeartbeat(t *testing.T) {
	report := settlementReportFixture()
	completed, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	g := testQualificationObservation()
	steps := []string{"deferred", "matched", "absent", "malformed", "duplicate", "stale", "ordinary", "replaced", "unreported"}
	replacement := make(chan string, 1)
	open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/nodes/qualification/challenge" {
			http.Error(w, "deferred", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/nodes/heartbeat" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Sequence < 1 || req.Sequence > int64(len(steps)) || req.Capabilities == nil {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		step := steps[req.Sequence-1]
		caps := req.Capabilities
		if step == "unreported" {
			if caps["service_upgrade"] != nil {
				t.Error("reported a replaced marker")
			}
			// Even a full response cannot settle an unsubmitted report.
			caps["service_upgrade"] = completed
		} else if got, ok := upgradegrant.ParseTerminal(caps["service_upgrade"]); !ok || got != report {
			t.Error("missing completed report")
		}
		const field = "service_upgrade_settlement"
		reply := map[string]any{
			"id": commandTestNode, "sequence": req.Sequence, "state": "Validating",
			"linux_smoke_current": true, "capabilities": caps, field: report,
		}
		switch step {
		case "absent":
			delete(reply, field)
		case "malformed", "ordinary":
			reply[field] = "invalid"
		case "stale":
			reply["sequence"] = req.Sequence - 1
		case "replaced":
			path := <-replacement
			if path == "" || os.WriteFile(path+".next", completed, 0400) != nil || os.Rename(path+".next", path) != nil {
				t.Error("could not replace marker")
			}
		}
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Error(err)
			return
		}
		if step == "duplicate" {
			raw = append([]byte(`{"service_upgrade_settlement":null,`), raw[1:]...)
		}
		w.Write(raw)
	}))
	marker := filepath.Join(dir, ServiceUpgradePendingFile)
	replacement <- marker
	close(replacement)
	if err := os.WriteFile(marker, completed, 0400); err != nil {
		t.Fatal(err)
	}
	prior := open()
	cfg := prior.cfg
	prior.Close()
	cfg.ExpectedNodeID = commandTestNode
	c, pending, err := openService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), openClient)
	if err != nil || pending {
		t.Fatal("terminal service selection", err)
	}
	defer c.Close()
	c.cfg.HelperSocket, c.cfg.AutoQualification = "/fixture", true
	c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
		return g, nil
	}, func(context.Context, string, string) (hostruntime.Receipt, error) {
		t.Fatal("unexpected qualification launch")
		return hostruntime.Receipt{}, nil
	})
	c.SetQualificationProvenanceHelpers(nil, nil)
	for i, step := range steps {
		if step == "matched" {
			// Subsequently exercise ordinary success with current progress.
			now := time.Now()
			q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: commandTestNode, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			r := testQualificationReceipt(q, g)
			a := qualificationAccepted{ChallengeID: q.ID, Epoch: 1, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), Scope: "linux_smoke_only", AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
			c.state.Qualification = &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r, Accepted: &a}
		}
		if step == "ordinary" {
			if err := c.Heartbeat(t.Context()); err != nil {
				t.Fatal(err)
			}
		} else {
			got, ok, err := c.HeartbeatWithUpgradeSettlement(t.Context())
			want := step == "matched" || step == "deferred"
			if ok != want || ok && !got.Matches(commandTestNode, report) || !ok && got != (upgradegrant.SettlementAck{}) {
				t.Fatalf("%s: wrong settlement, got match %t, error %v", step, ok, err)
			}
			if (err != nil) != (step == "deferred" || step == "stale") || HeartbeatAccepted(err) != (step == "deferred") {
				t.Fatalf("%s: unexpected heartbeat result %v", step, err)
			}
		}
		after, err := os.ReadFile(marker)
		if err != nil || !bytes.Equal(after, completed) || c.state.Sequence != int64(i+1) {
			t.Fatal("marker or sequence changed unexpectedly", step, err)
		}
	}
}

func TestUpgradeSettlementRefusesControlledStart(t *testing.T) {
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("attempted to post a controlled heartbeat")
		http.Error(w, "unexpected", http.StatusBadRequest)
	}))
	c := open()
	defer c.Close()
	for _, pending := range []bool{true, false} {
		c.serviceUpgradePending = pending
		if !pending {
			c.rollbackHold = &rollbackHold{}
		}
		got, ok, err := c.HeartbeatWithUpgradeSettlement(t.Context())
		if err != errUpgradeHeartbeat || ok || got != (upgradegrant.SettlementAck{}) || c.state.Sequence != 0 ||
			c.rollbackHold != nil && c.rollbackHold.attempted {
			t.Fatal("consumed a controlled startup attempt")
		}
	}
}
