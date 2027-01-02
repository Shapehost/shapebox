package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestUpgradeVerify(t *testing.T) {
	a, b, c, d := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	args := []string{"--plan", "/protected/plan.json", "--recovery-dir", "/owner", "--checkpoint-sha256", a,
		"--operator-intent-sha256", b, "--receipt-sha256", c, "--qualification-sha256", d}
	pins := serviceinstall.RebootVerification{CheckpointSHA256: a, OperatorIntentSHA256: b, ReceiptSHA256: c, QualificationSHA256: d}
	result := serviceinstall.VerifiedReboot{Scope: "installed_reboot_rollback", Outcome: "rolled_back", JournalStages: 8,
		UpgradePlanSHA256: strings.Repeat("e", 64), ReceiptSHA256: c, QualificationSHA256: d, HeartbeatSequence: 7, Ready: "not_claimed"}
	for _, name := range []string{"accepted", "refused", "cancelled", "during", "short", "write-error", "unknown", "positional", "missing", "duplicate", "same", "empty", "short-hash", "zero", "uppercase"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out bytes.Buffer
			var w io.Writer = &out
			values := slices.Clone(args)
			called := 0
			switch name {
			case "unknown":
				values = append(values, "--recover")
			case "positional":
				values = append(values, "another")
			case "missing":
				values = values[:len(values)-2]
			case "duplicate":
				values = append(values, "--receipt-sha256="+c)
			case "same":
				values[7] = a
			case "empty":
				values[3] = ""
			case "short-hash":
				values[9] = c[:63]
			case "zero":
				values[11] = strings.Repeat("0", 64)
			case "uppercase":
				values[5] = strings.ToUpper(a)
			case "cancelled":
				cancel()
			case "short":
				w = verifyRefusedOutput{}
			case "write-error":
				w = verifyRefusedOutput{io.ErrClosedPipe}
			}
			err := runUpgradeVerify(ctx, values, w, func(step context.Context, path, dir string, got serviceinstall.RebootVerification) (serviceinstall.VerifiedReboot, error) {
				called++
				end, ok := step.Deadline()
				if !ok || time.Until(end) > 45*time.Second || step.Err() != nil || path != args[1] || dir != args[3] || got != pins {
					t.Fatal("changed input")
				}
				if name == "refused" {
					return result, serviceinstall.ErrRecoveryRequired
				}
				if name == "during" {
					cancel()
				}
				return result, nil
			})
			if name == "accepted" {
				expected := "{\"scope\":\"installed_reboot_rollback\",\"outcome\":\"rolled_back\",\"upgrade_plan_sha256\":\"" + result.UpgradePlanSHA256 + "\",\"receipt_sha256\":\"" + c + "\",\"journal_stages\":8,\"heartbeat_sequence\":7,\"qualification_sha256\":\"" + d + "\",\"ready\":\"not_claimed\"}\n"
				if err != nil || called != 1 || out.String() != expected {
					t.Fatal("incorrect verification result", err)
				}
				return
			}
			if err == nil || out.Len() != 0 {
				t.Fatal("verification leaked a partial result")
			}
			expectedCalls := 0
			switch name {
			case "refused", "during", "short", "write-error":
				expectedCalls = 1
			case "cancelled":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, errUpgradeVerifyUsage) {
					t.Fatal(err)
				}
			}
			if called != expectedCalls {
				t.Fatalf("unexpected reads %d", called)
			}
		})
	}
	var out bytes.Buffer
	if err := run([]string{"node", "upgrade-verify"}, &out); !errors.Is(err, errUpgradeVerifyUsage) || out.Len() != 0 {
		t.Fatal("expected guarded dispatch")
	}
}

type verifyRefusedOutput struct{ err error }

func (v verifyRefusedOutput) Write(p []byte) (int, error) { return len(p) - 1, v.err }
