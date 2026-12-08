package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRebootPreparedTransportUsesFreshAuthorityWithoutFallback(t *testing.T) {
	for _, mode := range []string{"complete", "wrong-final-scope", "prepare-failed"} {
		t.Run(mode, func(t *testing.T) {
			raw, e := os.ReadFile("testdata/reboot-receipt.json")
			if e != nil {
				t.Fatal(e)
			}
			var receipt hostruntime.RebootRetirementReceipt
			if e = json.Unmarshal(raw, &receipt); e != nil {
				t.Fatal(e)
			}
			now := time.Now().UTC()
			c := receipt.Command
			c.IssuedAt = now
			c.Registration.IssuedAt = now
			c.Registration.ExpiresAt = now.Add(5 * time.Minute)
			c.RegistrationSHA256 = c.Registration.SHA256()
			g := receipt.Graph
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			prepGrant, e := signer.SignRebootPreparation(c.SHA256For(g), c.Registration.NodeID, c.Registration.CurrentGenerationSHA256, c.OperationID, now, now.Add(120*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			authority := hostruntime.RebootRetirementExecution{Command: c, Graph: g, Grant: prepGrant}
			prepared := hostruntime.RebootPreparation{Version: 1, Nonce: strings.Repeat("1", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256For(g), GraphSHA256: g.SHA256(), CurrentGenerationSHA256: c.Registration.CurrentGenerationSHA256, ReadyAt: now, ExpiresAt: now.Add(30 * time.Second)}
			var paths []string
			committed := false
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					t.Error("missing original node identity")
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/nodes/recovery/prepare-authorize":
					json.NewEncoder(w).Encode(authority)
				case "/v1/nodes/recovery/prepared-authorize":
					var actual hostruntime.RebootPreparation
					if json.NewDecoder(r.Body).Decode(&actual) != nil || actual != prepared {
						t.Error("prepared envelope changed")
					}
					final := authority
					scope := executiongrant.RebootPreparedRetirementScope
					if mode == "wrong-final-scope" {
						scope = executiongrant.RebootRetirementScope
					}
					final.Grant, e = signer.SignCheckpoint(scope, prepared.SHA256(), c.Registration.NodeID, c.Registration.CurrentGenerationSHA256, c.OperationID, time.Now().UTC(), prepared.ExpiresAt)
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(final)
				case "/v1/nodes/recovery/complete":
					if !committed {
						t.Error("completion before helper result")
					}
					json.NewEncoder(w).Encode(map[string]string{"state": "compute_retired_storage_held"})
				default:
					t.Errorf("unexpected fallback route %s", r.URL.Path)
					http.Error(w, "unexpected", 400)
				}
			}))
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fixture/helper.sock"
			result, e := client.ExecutePreparedRebootRetirement(context.Background(), c.OperationID,
				func(ctx context.Context, socket string, in hostruntime.RebootRetirementExecution) (hostruntime.RebootPreparation, error) {
					if socket != "/fixture/helper.sock" || in.Command.SHA256For(in.Graph) != c.SHA256For(g) {
						t.Error("helper authority changed")
					}
					if mode == "prepare-failed" {
						return hostruntime.RebootPreparation{}, errors.New("fixture preparation failure")
					}
					return prepared, nil
				}, func(ctx context.Context, socket string, in hostruntime.RebootPreparedCommit) (hostruntime.RebootRetirementResult, error) {
					if executiongrant.VerifyCheckpointFor(signer.PublicKey(), in.Grant, executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), c.Registration.NodeID, c.Registration.CurrentGenerationSHA256, c.OperationID, time.Now().UTC()) != nil {
						t.Error("invalid fresh grant")
					}
					committed = true
					return hostruntime.RebootRetirementResult{Version: c.Version, CommandSHA256: c.SHA256For(g), RetirementJournalSHA256: c.RetirementJournalSHA256For(g), CurrentGeneration: c.Registration.CurrentGeneration, TerminationBasis: "authenticated_same_node_boot_transition", ProcessStateLost: true, CompletedAt: time.Now().UTC()}, nil
				})
			want := []string{"/v1/nodes/recovery/prepare-authorize"}
			if mode != "prepare-failed" {
				want = append(want, "/v1/nodes/recovery/prepared-authorize")
			}
			if mode == "complete" {
				want = append(want, "/v1/nodes/recovery/complete")
				if e != nil || !result.ValidFor(c, g) {
					t.Fatal(e)
				}
			} else if e == nil || committed {
				t.Fatal("failed phase fell through", e)
			}
			if !reflect.DeepEqual(paths, want) {
				t.Fatalf("routes %v want %v", paths, want)
			}
		})
	}
}
