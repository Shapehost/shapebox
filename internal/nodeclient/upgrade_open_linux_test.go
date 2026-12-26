package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestOpenService(t *testing.T) {
	for _, name := range []string{"ordinary", "pending", "completed", "malformed", "partial", "duplicate", "wrong_outcome", "orphan", "temp", "existing_ack", "missing_lock", "missing_identity", "wrong_node", "missing_node", "trust_change", "revoked", "marker_exchange", "identity_exchange", "state_exchange"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			open, dir := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }))
			client := open()
			cfg := client.cfg
			client.Close()
			cfg.ExpectedNodeID = commandTestNode
			lock := filepath.Join(dir, "lock")
			identity := filepath.Join(dir, upgradeIdentityName)
			original, err := os.ReadFile(identity)
			must(err)
			defer clear(original)
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			p, err := json.Marshal(upgradeAckFixture().Pending)
			must(err)
			raw := string(p)
			switch name {
			case "ordinary", "orphan":
				raw = ""
			case "malformed":
				raw = "{}"
			case "partial":
				raw = strings.TrimSuffix(raw, "}") + `,"outcome":"completed"}`
			case "duplicate":
				raw = `{"plan_sha256":"` + strings.Repeat("c", 64) + `",` + raw[1:]
			case "completed", "wrong_outcome":
				result := "completed"
				if name == "wrong_outcome" {
					result = "node_unverified"
				}
				raw = strings.TrimSuffix(raw, "}") + `,"outcome":"` + result + `","receipt_sha256":"` + strings.Repeat("a", 64) + `"}`
			case "missing_lock":
				must(os.Remove(lock))
			case "missing_identity":
				must(os.Remove(identity))
			case "wrong_node":
				cfg.ExpectedNodeID = strings.Repeat("e", 32)
			case "missing_node":
				cfg.ExpectedNodeID = ""
			case "trust_change":
				ca, _, e := nodepki.GenerateCA()
				must(e)
				must(os.WriteFile(cfg.NodeCAFile, ca, 0600))
			case "revoked":
				must(os.WriteFile(filepath.Join(dir, revocationFile), []byte(`{"version":1,"node_id":"`+commandTestNode+`"}`), 0600))
			}
			if raw != "" {
				must(os.WriteFile(marker, []byte(raw), 0400))
			}
			switch name {
			case "orphan", "existing_ack":
				must(os.WriteFile(filepath.Join(dir, upgradeAckName), nil, 0400))
			case "temp":
				must(os.Symlink("missing", filepath.Join(dir, upgradeAckTemp)))
			}
			opener := func(c Config, historical bool, root *os.File, controlled bool) (*Client, error) {
				got, e := openClient(c, historical, root, controlled)
				if e != nil {
					return nil, e
				}
				switch name {
				case "marker_exchange":
					must(os.Rename(marker, marker+".old"))
					must(os.WriteFile(marker, p, 0400))
				case "identity_exchange":
					must(os.Rename(identity, identity+".old"))
					must(os.WriteFile(identity, original, 0600))
				case "state_exchange":
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0700))
				}
				return got, nil
			}
			got, pending, err := openService(cfg, uint32(os.Geteuid()), uint32(os.Getegid()), opener)
			if got != nil {
				defer got.Close()
			}
			switch name {
			case "ordinary", "completed", "pending":
				if err != nil || got == nil || pending != (name == "pending") || got.serviceUpgradePending != pending {
					t.Fatal("unexpected startup result", pending, err)
				}
			default:
				if err == nil || pending || got != nil {
					t.Fatal("accepted uncertain startup")
				}
			}
			if name == "pending" {
				step, cancel := context.WithCancel(t.Context())
				cancel()
				if got.StartServiceUpgrade(step) == nil || got.serviceUpgradePending || got.StartServiceUpgrade(t.Context()) == nil {
					t.Fatal("reused pending selection")
				}
			}
			if name == "revoked" && !errors.Is(err, ErrNodeRevoked) {
				t.Fatal("lost revocation")
			}
			if name == "missing_lock" {
				if _, e := os.Lstat(lock); !os.IsNotExist(e) {
					t.Fatal("created lock")
				}
			}
			current, e := os.ReadFile(identity)
			defer clear(current)
			if name == "missing_identity" || name == "state_exchange" {
				if !os.IsNotExist(e) {
					t.Fatal("generated identity")
				}
			} else if e != nil || !bytes.Equal(original, current) {
				t.Fatal("changed identity")
			}
		})
	}
}
