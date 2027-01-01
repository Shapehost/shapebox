//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01CrashHeartbeatEvidence(t *testing.T) {
	for _, name := range []string{"swapped", "before-swap", "after-start", "intent", "swapped-link", "issued", "stale",
		"future", "predecessor", "write-risk", "generation", "inode", "sequence", "issuer", "source", "target", "receipt"} {
		t.Run(name, func(t *testing.T) {
			n := 7
			if name == "before-swap" {
				n--
			} else if name == "after-start" {
				n++
			}
			o, f := ins01RollbackWitnessFixture(t, n)
			now := f.now.Add(12 * time.Second)
			review := now.Add(20 * time.Second)
			files := o.journal.records[o.journal.attempts[0]]
			switch name {
			case "intent":
				files["rollback_intent.json"] += " "
			case "swapped-link":
				files["swapped.json"] = files["swap_intent.json"]
			case "issued":
				now = o.plan.Authorization.Payload.ExpiresAt.Add(-time.Second)
				review = now.Add(2 * time.Second)
			case "stale":
				review = now
			case "future":
				o.at = now.Add(time.Microsecond)
			case "predecessor":
				o.at = f.now.Add(-time.Microsecond)
			case "write-risk":
				o.proof.Compat.Record.HelperStartWritesState = true
			case "generation":
				o.generation = hash(nil)
			case "inode":
				o.inode = o.proof.Generation.CgroupInode
			case "sequence":
				o.sequence = math.MaxInt64 - 1
			case "issuer":
				o.head.HeadSHA256 = hash(nil)
			case "source":
				o.in.Enrollment.Generation = hash(nil)
			case "target":
				o.in.TargetSHA256 = hash(nil)
			case "receipt":
				files["receipt.json"] = "{}"
			}
			e, ok := o.crashEvidence(now, review)
			if name != "swapped" {
				if ok || e.Rollback != nil || e.Forward != nil {
					t.Fatal("accepted incorrect crash evidence")
				}
				return
			}
			if !ok || e.Forward != nil || e.Rollback == nil || e.Head != o.head || e.ReviewUntil != review {
				t.Fatal("missing swapped observation")
			}
			b := e.Rollback
			r := b.Registration
			if !r.Valid() || r.Sequence != o.sequence+1 || r.Certificate != o.in.Enrollment.Fingerprint ||
				r.Intent != f.now || r.RollbackIntent != o.at || r.Generation != o.generation || r.SourceGeneration != f.b.GenerationSHA256 ||
				r.IssuerHeadSHA256 != o.head.HeadSHA256 || r.Binding.FromReceiptSHA256 != f.b.FromReceiptSHA256 ||
				r.Binding.PlanSHA256 != o.in.PlanSHA256 || r.Binding.AuthorizationSHA256 != f.b.AuthorizationSHA256 ||
				b.IntentRecord != files["rollback_intent.json"] || r.RollbackIntentSHA256 != hash([]byte(b.IntentRecord)) ||
				b.TargetHelper != f.b.TargetAgentSHA256 || b.TargetManifest != f.b.ManifestSHA256 ||
				!b.Prior.PendingResolved || b.Prior.Attempts == nil || len(b.Prior.Attempts) != 0 ||
				b.Prior.NodeID != f.a.NodeID || b.Prior.HeadSHA256 != f.b.FromReceiptSHA256 || b.Prior.InstallSHA256 != b.Prior.HeadSHA256 {
				t.Fatal("registration lost an independent pin")
			}
			if _, ok := o.rollbackEvidence(now, review); ok {
				t.Fatal("ordinary observer accepted the crash-only prefix")
			}
		})
	}
}

func TestINS01CrashHeartbeatReadings(t *testing.T) {
	o, f := ins01RollbackWitnessFixture(t, 7)
	e, ok := o.crashEvidence(f.now.Add(12*time.Second), f.now.Add(30*time.Second))
	if !ok {
		t.Fatal("missing signed fixture")
	}
	at := time.Now().UTC()
	reg := e.Rollback.Registration
	reg.Intent, reg.RollbackIntent, reg.Expires = at.Add(-time.Minute), at.Add(-time.Second), at.Truncate(time.Second).Add(time.Hour)
	id := strings.Repeat("3", 32)
	for _, name := range []string{"both", "early", "missing", "extra", "stale", "failed", "changed", "foreign", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			step, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			calls := 0
			v := &ins01CrashReadings{sample: func(context.Context) (string, error) {
				calls++
				if name == "failed" && calls == 1 {
					return "", ErrRecoveryRequired
				}
				if name == "changed" && calls == 2 {
					return strings.Repeat("5", 32), nil
				}
				return id, nil
			}}
			if name == "early" {
				if _, err := v.observe(step); err == nil {
					t.Fatal("accepted a sample before the POST")
				}
			}
			wait := func(ctx context.Context, invocation string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
				c := upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: invocation, AcceptedAt: at}
				// Ignore observer errors here. The owner must independently
				// reject partial or failed review despite a matching reply.
				_, _ = v.observe(ctx)
				if name != "missing" {
					_, _ = v.observe(ctx)
				}
				switch name {
				case "extra":
					_, _ = v.observe(ctx)
				case "stale":
					c.AcceptedAt = reg.Intent
				case "foreign":
					c.Registration.Sequence++
				case "cancelled":
					cancel()
				}
				return c, nil
			}
			c, err := v.confirm(step, id, reg, wait)
			if name == "both" {
				if err != nil || !c.Matches(reg, id) || calls != 2 {
					t.Fatal("did not confirm the same live invocation twice")
				}
			} else if err == nil || c != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("accepted invalid observations")
			}
			if _, err := v.confirm(step, id, reg, wait); err == nil {
				t.Fatal("reused a confirmation")
			}
			if _, err := v.observe(step); err == nil {
				t.Fatal("observer outlived its operator call")
			}
		})
	}
}
