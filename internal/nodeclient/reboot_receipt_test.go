package nodeclient

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestRebootReceiptReadsOnlyDedicatedEndpointWithoutHelper(t *testing.T) {
	raw, e := os.ReadFile("testdata/reboot-receipt.json")
	if e != nil {
		t.Fatal(e)
	}
	var original hostruntime.RebootRetirementReceipt
	if e = json.Unmarshal(raw, &original); e != nil || !original.Valid() {
		t.Fatal("invalid test receipt", e)
	}
	for _, name := range []string{"historical", "foreign-node", "foreign-operation", "wrong-journal", "unexpected-grant"} {
		t.Run(name, func(t *testing.T) {
			receipt := original
			switch name {
			case "foreign-node":
				receipt.Command.Registration.NodeID = strings.Repeat("a", 32)
				receipt.Command.RegistrationSHA256 = receipt.Command.Registration.SHA256()
			case "foreign-operation":
				receipt.Command.OperationID = strings.Repeat("9", 32)
			}
			receipt.Result.CommandSHA256 = receipt.Command.SHA256For(receipt.Graph)
			receipt.Result.RetirementJournalSHA256 = receipt.Command.RetirementJournalSHA256For(receipt.Graph)
			if name == "wrong-journal" {
				receipt.Result.RetirementJournalSHA256 = strings.Repeat("0", 64)
			}
			response, e := json.Marshal(receipt)
			if e != nil {
				t.Fatal(e)
			}
			if name == "unexpected-grant" {
				var obj map[string]any
				if e = json.Unmarshal(response, &obj); e != nil {
					t.Fatal(e)
				}
				obj["grant"] = map[string]any{}
				response, e = json.Marshal(obj)
				if e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != "/v1/nodes/recovery/receipt" || r.Method != http.MethodPost {
					t.Errorf("unexpected execution route: %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected route", 400)
					return
				}
				if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					t.Error("missing node TLS identity")
				}
				var request map[string]string
				if e := json.NewDecoder(r.Body).Decode(&request); e != nil || len(request) != 1 || request["operation_id"] != original.Command.OperationID {
					t.Errorf("unexpected request: %v %v", request, e)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write(response)
			}))
			client := open()
			defer client.Close()
			if client.cfg.HelperSocket != "" {
				t.Fatal("fixture unexpectedly configures helper")
			}
			got, e := client.RebootRetirementReceipt(context.Background(), original.Command.OperationID)
			if name == "historical" {
				if e != nil || !got.Valid() {
					t.Fatal("historical retrieval failed", e)
				}
			} else if e == nil {
				t.Fatal("invalid receipt accepted")
			}
			if calls != 1 {
				t.Fatal("unexpected additional requests", calls)
			}
		})
	}
}
