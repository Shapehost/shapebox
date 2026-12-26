//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRollbackWitnessArchive(t *testing.T) {
	s, head, first, _ := rollbackSuccessorFixture(t, "/var/lib/test-service-data", 1, 12)
	modern := modernRollbackObservationFixture(t, head.Proofs[0], first["receipt.json"], hash([]byte("issuer")))
	node, plan := s.NodeID, modern.baseline.plan
	raw, err := encodeRollbackObservation(node, plan, modern)
	if err != nil {
		t.Fatal(err)
	}
	// A genuine version 1 record passes the underlying store. The modern
	// archive must refuse it even with a matching independent pin.
	legacy := modern
	legacy.confirmation = upgradegrant.RollbackHeartbeatConfirmation{}
	_, rows := healthJournalFixture()
	for _, row := range rows {
		row["_BOOT_ID"] = strings.ReplaceAll(legacy.window.bootID, "-", "")
	}
	const deferred = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
	rows[2]["MESSAGE"], rows[3]["MESSAGE"] = deferred, deferred
	legacy.journal = string(encodeHealthJournal(t, rows))
	if _, err := encodeRollbackObservation(node, plan, legacy); err != nil {
		t.Fatal("invalid legacy control", err)
	}

	for _, fault := range []string{
		"historical_reopen", "duplicate", "legacy", "legacy_reopen", "invalid_confirmation", "wrong_node", "wrong_plan",
		"missing_publish", "missing_current", "unsafe_directory", "cancel", "lost_ack", "cancel_publish", "changed_after_publish",
		"read_node", "read_plan", "lost_pin", "wrong_pin", "changed_pin", "late_pin_error", "read_cancel", "late_cancel", "late_exchange", "tampered",
	} {
		t.Run(fault, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			root := t.TempDir()
			must(os.Chmod(root, 0700))
			path := filepath.Join(root, plan+".health")
			open := func() *os.File {
				dir, err := os.Open(root)
				must(err)
				t.Cleanup(func() { dir.Close() })
				return dir
			}
			var pin string
			publications, reads := 0, 0
			a := rollbackWitnessArchive{
				dir: open(), node: node, plan: plan,
				publish: func(step context.Context, digest string) error {
					publications++
					stored, err := os.ReadFile(path)
					if step.Err() != nil || err != nil || !bytes.Equal(stored, raw) || digest != hash(raw) || publications != 1 || reads != 0 {
						t.Fatal("unexpected publication or missing original record")
					}
					pin = digest
					switch fault {
					case "lost_ack":
						return ErrRecoveryRequired
					case "cancel_publish":
						cancel()
					}
					return nil
				},
				current: func(context.Context) (string, error) {
					reads++
					if fault == "changed_after_publish" && reads == 2 {
						return hash(nil), nil
					}
					return pin, nil
				},
			}
			if !a.ready(ctx) {
				t.Fatal("new private archive unavailable")
			}
			value := modern
			switch fault {
			case "legacy":
				value = legacy
			case "invalid_confirmation":
				value.confirmation.Invocation = ""
			case "wrong_node":
				a.node = strings.Repeat("b", 32)
			case "wrong_plan":
				a.plan = hash(nil)
			case "missing_publish":
				a.publish = nil
			case "missing_current":
				a.current = nil
			case "unsafe_directory":
				must(os.Chmod(root, 0755))
			case "cancel":
				cancel()
			}
			switch fault {
			case "missing_publish", "missing_current", "unsafe_directory", "cancel":
				if a.ready(ctx) {
					t.Fatal("unsafe archive ready for publication")
				}
				fallthrough
			case "legacy", "invalid_confirmation", "wrong_node", "wrong_plan":
				if a.retain(ctx, value) != ErrRecoveryRequired || publications != 0 {
					t.Fatal("published invalid observation")
				}
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != 0 {
					t.Fatal("invalid observation reserved a name", err)
				}
				return
			case "lost_ack", "cancel_publish", "changed_after_publish":
				if a.retain(ctx, modern) != ErrRecoveryRequired || publications != 1 {
					t.Fatal("uncertain publication accepted")
				}
				if a.ready(t.Context()) || a.retain(t.Context(), modern) != ErrRecoveryRequired || publications != 1 {
					t.Fatal("retried uncertain publication")
				}
				return
			case "legacy_reopen":
				store := rollbackObservationStore{dir: a.dir, node: node, plan: plan, syncFile: (*os.File).Sync}
				var err error
				pin, err = store.store(ctx, legacy)
				must(err)
			default:
				must(a.retain(ctx, modern))
				if publications != 1 || reads != 2 || a.ready(ctx) {
					t.Fatal("missing publication checks or reused name")
				}
			}
			if fault == "duplicate" {
				next := modern
				next.confirmation.Registration.Sequence++
				if a.retain(ctx, next) != ErrRecoveryRequired || publications != 1 {
					t.Fatal("replaced original observation")
				}
			}
			// Reopen with read authority only. Evidence describes the original
			// restart, independent of the current certificate lifetime.
			must(a.dir.Close())
			reads = 0
			reader := rollbackWitnessArchive{dir: open(), node: node, plan: plan, current: func(context.Context) (string, error) {
				reads++
				switch fault {
				case "lost_pin":
					return "", ErrRecoveryRequired
				case "wrong_pin":
					return hash(nil), nil
				case "changed_pin":
					if reads == 2 {
						return hash(nil), nil
					}
				case "late_pin_error":
					if reads == 2 {
						return pin, ErrRecoveryRequired
					}
				case "late_exchange":
					if reads == 2 {
						must(os.Rename(path, path+".original"))
						must(os.WriteFile(path, raw, 0600))
					}
				case "late_cancel":
					if reads == 2 {
						cancel()
					}
				}
				return pin, nil
			}}
			switch fault {
			case "read_node":
				reader.node = strings.Repeat("b", 32)
			case "read_plan":
				reader.plan = hash(nil)
				must(os.Rename(path, filepath.Join(root, reader.plan+".health")))
			case "read_cancel":
				cancel()
			case "tampered":
				must(os.WriteFile(path, []byte("changed"), 0600))
			}
			got, err := reader.load(ctx)
			switch fault {
			case "late_exchange", "late_cancel", "changed_pin", "late_pin_error":
				if reads != 2 {
					t.Fatal("did not reach second pin check")
				}
			}
			if fault == "historical_reopen" || fault == "duplicate" {
				if err != nil || got != modern || reads != 2 {
					t.Fatal("lost original witness on reopen", err)
				}
			} else if err != ErrRecoveryRequired || got != (rollbackWitnessEvidence{}) {
				t.Fatal("released uncertain or legacy observation")
			}
		})
	}
}
