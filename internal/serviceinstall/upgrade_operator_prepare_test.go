//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestPrepareRetention(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	valid := upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 3,
		Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("prior")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("grant"))},
		IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
		Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
	}
	for _, fault := range []string{
		"missing_open", "wrong_node", "wrong_plan", "invalid", "expired", "future", "existing", "dangling", "unsafe", "canceled", "missing_dir",
		"parent_canceled", "step_canceled", "late_file", "late_mode", "late_entry", "closed", "sequence", "repeat",
	} {
		t.Run(fault, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			parent, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			dir, err := os.Open(root)
			must(err)
			defer dir.Close()
			path := filepath.Join(root, valid.Binding.PlanSHA256+".confirmation")
			client := OperatorPinClient{Node: valid.Node, Plan: valid.Binding.PlanSHA256, Open: func(context.Context) (*upgradegrant.CustodyStream, error) {
				t.Fatal("contacted custodian for refused attempt")
				return nil, ErrRecoveryRequired
			}}
			reviewed := valid
			switch fault {
			case "missing_open":
				client.Open = nil
			case "wrong_node":
				client.Node = strings.Repeat("d", 32)
			case "wrong_plan":
				client.Plan = hash(nil)
			case "invalid":
				reviewed.Sequence = 0
			case "expired":
				reviewed.Expires = now.Add(-time.Second)
			case "future":
				reviewed.RollbackIntent = now.Add(time.Minute)
			case "existing":
				must(os.WriteFile(path, []byte("existing"), 0600))
			case "dangling":
				must(os.Symlink(path+".missing", path))
			case "unsafe":
				must(os.Chmod(root, 0755))
			case "canceled":
				cancel()
			case "missing_dir":
				dir = nil
			}
			retain, err := client.PrepareRetention(parent, dir, reviewed)
			switch fault {
			case "parent_canceled", "step_canceled", "late_file", "late_mode", "late_entry", "closed", "sequence", "repeat":
				if err != nil || retain == nil {
					t.Fatal("preparation failed", err)
				}
				step, stop := context.WithCancel(t.Context())
				defer stop()
				good := upgradegrant.RollbackHeartbeatConfirmation{Registration: valid, Invocation: strings.Repeat("b", 32), AcceptedAt: now.Add(-time.Second)}
				got := good
				switch fault {
				case "parent_canceled":
					cancel()
				case "step_canceled":
					stop()
				case "late_file":
					must(os.WriteFile(path, []byte("existing"), 0600))
				case "late_mode":
					must(os.Chmod(root, 0755))
				case "late_entry":
					must(os.WriteFile(filepath.Join(root, "unrelated"), []byte("changed"), 0600))
				case "closed":
					must(dir.Close())
				case "sequence", "repeat":
					got.Registration.Sequence++
				}
				if err := retain(step, got); err == nil {
					t.Fatal("accepted uncertain confirmation")
				}
				if fault == "repeat" && retain(step, good) == nil {
					t.Fatal("retried a refused callback")
				}
			default:
				if err == nil || retain != nil {
					t.Fatal("prepared an invalid archive")
				}
			}
			switch fault {
			case "existing", "late_file":
				raw, err := os.ReadFile(path)
				must(err)
				if string(raw) != "existing" {
					t.Fatal("overwrote prior record")
				}
			case "dangling":
				target, err := os.Readlink(path)
				must(err)
				if target != path+".missing" {
					t.Fatal("replaced link")
				}
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("followed link", err)
				}
			default:
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("created a refused confirmation", err)
				}
			}
		})
	}
}
