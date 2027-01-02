//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Drive the same two separate authenticated posts as the installed node.
// The terminal member deliberately differs from its stored JSONB encoding.
func TestUpgradeReportInspection(t *testing.T) {
	for _, name := range []string{"settle", "lost_reply", "refuse"} {
		t.Run(name, func(t *testing.T) {
			f := upgradeSettlementWithValidity(t, 20*time.Minute)
			r := f.review
			terminal := upgradegrant.Terminal(r.Report)
			prefix := `{"host_generation_sha256":"` + r.Generation + `","service_upgrade":`
			pending := `{"authorization_sha256":"` + terminal.Authorization + `","plan_sha256":"` + terminal.Plan + `"}`
			f.postHeartbeat(t, []byte(prefix+pending+`}`))
			observed := UpgradeReportObservation{
				Node: f.node, Fingerprint: r.Fingerprint, Generation: r.Generation, Head: r.Head,
				Report: terminal, FirstSequence: f.review.LastSequence,
			}
			reader, err := NewStore(f.db).NewUpgradeSettlementReader(f.node, r.Head.InstallSHA256, r.Head.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			body := `{ "outcome":"completed", "receipt_sha256":"` + terminal.Receipt + `","plan_sha256":"` + terminal.Plan + `","authorization_sha256":"` + terminal.Authorization + `" }`
			caps := []byte(prefix + body + `}`)
			seq := observed.FirstSequence + 1
			nodes := enrollment.NewStore(f.db, nil)
			n, err := nodes.Heartbeat(f.ctx, f.leaf, seq, caps)
			if err != nil {
				t.Fatal(err)
			}
			before := f.settlementSnapshot(t)
			var zero upgradegrant.SettlementAck
			if ack, err := reader.Confirm(f.ctx, f.leaf, n, seq, caps); err == nil || ack != zero {
				t.Fatal("readback created a first settlement", err)
			}

			if name == "refuse" {
				noReview := func(context.Context, []byte, func(context.Context, string, []byte, []byte) error) error {
					t.Fatal("unrelated heartbeat consumed live review")
					return ErrConflict
				}
				other := upgradeHistoryHash([]byte("other"))
				for field, change := range map[string]func(*UpgradeReportObservation){
					"node":           func(p *UpgradeReportObservation) { p.Node = other[:32] },
					"certificate":    func(p *UpgradeReportObservation) { p.Fingerprint = other },
					"generation":     func(p *UpgradeReportObservation) { p.Generation = other },
					"first sequence": func(p *UpgradeReportObservation) { p.FirstSequence = seq },
					"install":        func(p *UpgradeReportObservation) { p.Head.InstallSHA256 = other },
					"plan":           func(p *UpgradeReportObservation) { p.Report.Plan = other },
				} {
					bad := observed
					change(&bad)
					if ack, err := reader.ConfirmInspected(f.ctx, f.leaf, n, seq, caps, bad, noReview); !errors.Is(err, ErrConflict) || ack != zero {
						t.Fatal("expected a conflict for mismatched observation", field, err)
					}
				}
				stopped, cancel := context.WithCancel(f.ctx)
				cancel()
				if ack, err := reader.ConfirmInspected(stopped, f.leaf, n, seq, caps, observed, noReview); !errors.Is(err, context.Canceled) || ack != zero {
					t.Fatal("canceled request reached inspection", err)
				}
				if ack, err := reader.ConfirmInspected(f.ctx, f.leaf, n, seq+1, caps, observed, noReview); !errors.Is(err, ErrConflict) || ack != zero {
					t.Fatal("sequence mismatch reached inspection", err)
				}
				duplicate := append([]byte(`{"service_upgrade":null,`), caps[1:]...)
				if ack, err := reader.ConfirmInspected(f.ctx, f.leaf, n, seq, duplicate, observed, noReview); !errors.Is(err, ErrInvalid) || ack != zero {
					t.Fatal("duplicate report reached inspection", err)
				}
				if ack, err := reader.ConfirmInspected(f.ctx, f.leaf, n, seq, caps, observed, nil); !errors.Is(err, ErrInvalid) || ack != zero {
					t.Fatal("missing inspection accepted", err)
				}
				for _, cause := range []string{"lost_lock", "exact_bytes", "issuer", "envelope", "receipt", "inventory"} {
					pin := observed
					request := caps
					if cause == "issuer" {
						pin.Head.HeadSHA256 = other
					}
					if cause == "inventory" {
						request = append([]byte(`{"extra":true,`), caps[1:]...)
					}
					called := false
					inspect := func(step context.Context, raw []byte, commit func(context.Context, string, []byte, []byte) error) error {
						called = true
						held, lose := context.WithCancel(step)
						defer lose()
						envelope, receipt := r.Envelope, r.Receipt
						switch cause {
						case "lost_lock":
							lose()
						case "exact_bytes":
							raw = bytes.Replace(raw, []byte("{ "), []byte("{"), 1)
						case "envelope":
							envelope = append(bytes.Clone(envelope), ' ')
						case "receipt":
							receipt = append(bytes.Clone(receipt), ' ')
						}
						if err := commit(held, upgradeHistoryHash(raw), envelope, receipt); err == nil {
							t.Fatal("accepted invalid evidence", cause)
						}
						return nil // The reviewer cannot swallow a refusal.
					}
					ack, err := reader.ConfirmInspected(f.ctx, f.leaf, n, seq, request, pin, inspect)
					if !called || err == nil || ack != zero || cause == "lost_lock" && !errors.Is(err, context.Canceled) {
						t.Fatal("unconfirmed report", cause, err)
					}
				}
				if f.settlementSnapshot(t) != before {
					t.Fatal("refusal changed accepted heartbeat or outcome")
				}
				return
			}

			step, limit := f.ctx, 8*time.Second
			if name == "lost_reply" {
				limit = 4 * time.Second
				var cancel context.CancelFunc
				step, cancel = context.WithTimeout(step, limit)
				defer cancel()
			}
			peer := &x509.Certificate{Raw: bytes.Clone(f.leaf.Raw)}
			request := bytes.Clone(caps)
			calls := 0
			inspect := func(locked context.Context, raw []byte, commit func(context.Context, string, []byte, []byte) error) error {
				calls++
				end, ok := locked.Deadline()
				if !ok || time.Until(end) > limit || string(raw) != body {
					t.Fatal("inspector received wrong deadline or report")
				}
				exact := upgradeHistoryHash(raw)
				// No caller buffer may change the pins used at commit.
				clear(raw)
				clear(request)
				clear(peer.Raw)
				clear(n.Capabilities)
				*n.LastHeartbeat = time.Time{}
				if err := commit(locked, exact, r.Envelope, r.Receipt); err != nil {
					return err
				}
				f.checkRetainedReport(t, "voided")
				if name == "lost_reply" {
					return ErrConflict
				}
				return nil
			}
			ack, err := reader.ConfirmInspected(step, peer, n, seq, request, observed, inspect)
			if calls != 1 {
				t.Fatal("expected one inspection", calls, err)
			}
			if name == "lost_reply" {
				if !errors.Is(err, errUpgradeReportUnconfirmed) || ack != zero {
					t.Fatal("acknowledged a failed final check", err)
				}
			} else if err != nil || !ack.Matches(f.node, terminal) {
				t.Fatal("missing first acknowledgement", err)
			}
			// A fresh admitted retry needs only the already retained outcome.
			retry, err := nodes.Heartbeat(f.ctx, f.leaf, seq+1, caps)
			if err != nil {
				t.Fatal(err)
			}
			retained := f.settlementSnapshot(t)
			ack, err = reader.Confirm(f.ctx, f.leaf, retry, seq+1, caps)
			if err != nil || !ack.Matches(f.node, terminal) || f.settlementSnapshot(t) != retained {
				t.Fatal("retry changed stored outcome or lost acknowledgement", err)
			}
			f.checkRetainedReport(t, "voided")
		})
	}
}
