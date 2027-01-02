//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package machines

import (
	"context"
	"encoding/base64"
	"math"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01SettlementFixture(t *testing.T) UpgradeReportObservation {
	t.Helper()
	hash := func(s string) string { return upgradeHistoryHash([]byte(s)) }
	key := base64.RawURLEncoding.EncodeToString([]byte(hash("issuer")[:32]))
	obs := UpgradeReportObservation{
		Node: hash("node")[:32], Fingerprint: hash("certificate"), Generation: hash("target"), FirstSequence: 7,
		Head: UpgradeIssuerHead{
			InstallSHA256: hash("install"), PublicKey: key, KeyID: executiongrant.KeyIDFor(key),
			HeadSHA256: hash("history"), Sequence: 1, CanonicalBytes: 1200,
		},
		Report: upgradegrant.Terminal{
			Authorization: hash("grant"), Plan: hash("plan"), Receipt: hash("receipt"), Outcome: "completed",
		},
	}
	if !obs.Valid() {
		t.Fatal("invalid observation fixture")
	}
	return obs
}

func TestINS01SettlementExchange(t *testing.T) {
	for _, name := range []string{"exact", "last-sequence", "initial", "skipped", "overflow", "node", "certificate", "generation", "install", "history", "issuer", "terminal", "startup", "wrong-ack", "rollback"} {
		t.Run(name, func(t *testing.T) {
			obs := ins01SettlementFixture(t)
			server := obs
			seq := int64(9)
			switch name {
			case "last-sequence":
				obs.FirstSequence, server.FirstSequence, seq = math.MaxInt64-2, math.MaxInt64-2, math.MaxInt64
			case "initial":
				seq = 8
			case "skipped":
				seq = 10
			case "overflow":
				obs.FirstSequence, server.FirstSequence, seq = math.MaxInt64-1, math.MaxInt64-1, math.MinInt64
			case "node":
				server.Node = obs.Generation[:32]
			case "certificate":
				server.Fingerprint = obs.Generation
			case "generation":
				server.Generation = obs.Fingerprint
			case "install":
				server.Head.InstallSHA256 = obs.Generation
			case "history":
				server.Head.CanonicalBytes++
			case "issuer":
				server.Head.PublicKey = base64.RawURLEncoding.EncodeToString([]byte(obs.Generation[:32]))
				server.Head.KeyID = executiongrant.KeyIDFor(server.Head.PublicKey)
			case "terminal":
				server.Report.Plan = obs.Generation
			case "startup":
				server.FirstSequence, seq = 8, 10
			case "rollback":
				server.Report.Outcome = "rolled_back"
			}
			ack := upgradegrant.SettlementAck{Node: server.Node, Report: server.Report}
			if name == "wrong-ack" {
				ack.Report.Receipt = server.Generation
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			a, b := coldStreamPair(t)
			done := make(chan error, 1)
			go func() { done <- PublishINS01Settlement(ctx, b, server, seq, ack) }()
			got, readErr := ReadINS01Settlement(ctx, a, obs)
			publishErr := <-done
			if ctx.Err() != nil {
				t.Fatal("exchange timed out")
			}
			if name == "exact" || name == "last-sequence" {
				if got != ack || readErr != nil || publishErr != nil {
					t.Fatal("exchange", readErr, publishErr)
				}
				if _, err := ReadINS01Settlement(ctx, a, obs); err == nil || PublishINS01Settlement(ctx, b, server, seq, ack) == nil {
					t.Fatal("reused a completed stream")
				}
			} else if readErr == nil || publishErr == nil || got != (upgradegrant.SettlementAck{}) {
				t.Fatal("false settlement", readErr, publishErr)
			}
		})
	}
}

func TestINS01SettlementReaderRefusals(t *testing.T) {
	obs := ins01SettlementFixture(t)
	for _, name := range []string{"trailing", "replay", "wrong-sequence", "zero-nonce", "changed-receipt", "changed-proof", "expired", "extended", "oversized", "cancel"} {
		t.Run(name, func(t *testing.T) {
			base, stop := context.WithTimeout(t.Context(), 12*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(base)
			defer cancel()
			a, b := coldStreamPair(t)
			done := make(chan bool, 1)
			go func() {
				got, err := ReadINS01Settlement(ctx, a, obs)
				done <- err != nil && got == (upgradegrant.SettlementAck{})
			}()
			var q ins01SettlementQuestion
			if !readINS01Report(b, 4096, &q) || q.Nonce == ([32]byte{}) || q.Observation != obs {
				t.Fatal("missing fresh request")
			}
			p := ins01SettlementProof{Question: q, Sequence: 9, Nonce: [32]byte{1}, Until: time.Now().Add(2 * time.Second).UnixNano()}
			switch name {
			case "replay":
				p.Question.Nonce[0] ^= 1
			case "wrong-sequence":
				p.Sequence = 8
			case "zero-nonce":
				p.Nonce = [32]byte{}
			case "expired":
				p.Until = time.Now().Add(-time.Second).UnixNano()
			case "extended":
				p.Until = time.Now().Add(10 * time.Second).UnixNano()
			}
			switch name {
			case "cancel":
				cancel()
			case "oversized":
				if _, err := b.Write([]byte{0, 0, 16, 1}); err != nil {
					t.Fatal(err)
				}
			default:
				if !writeINS01Report(b, p) {
					t.Fatal("proof")
				}
			}
			if name == "trailing" || name == "changed-receipt" || name == "changed-proof" {
				var echo [32]byte
				if !readINS01Report(b, 256, &echo) || echo != p.Nonce || !ins01ReportEOF(b) {
					t.Fatal("missing echo or half-close")
				}
				answer := ins01SettlementAnswer{Proof: p, Ack: upgradegrant.SettlementAck{Node: obs.Node, Report: obs.Report}}
				if name == "changed-receipt" {
					answer.Ack.Report.Receipt = obs.Generation
				} else if name == "changed-proof" {
					answer.Proof.Nonce[0] ^= 1
				}
				if !writeINS01Report(b, answer) {
					t.Fatal("answer")
				}
				if name == "trailing" {
					if _, err := b.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
				} else if err := b.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case refused := <-done:
				if !refused || base.Err() != nil {
					t.Fatal("reader failed to refuse")
				}
			case <-time.After(time.Second):
				t.Fatal("reader waited after refusal")
			}
		})
	}
}

func TestINS01SettlementPublisherRefusals(t *testing.T) {
	obs := ins01SettlementFixture(t)
	ack := upgradegrant.SettlementAck{Node: obs.Node, Report: obs.Report}
	for _, name := range []string{"zero-nonce", "expired", "extended", "truncated", "wrong-echo", "trailing", "cancel"} {
		t.Run(name, func(t *testing.T) {
			base, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(base)
			defer cancel()
			a, b := coldStreamPair(t)
			done := make(chan error, 1)
			go func() { done <- PublishINS01Settlement(ctx, b, obs, 9, ack) }()
			q := ins01SettlementQuestion{Observation: obs, Nonce: [32]byte{1}, Until: time.Now().Add(70 * time.Second).UnixNano()}
			switch name {
			case "zero-nonce":
				q.Nonce = [32]byte{}
			case "expired":
				q.Until = time.Now().Add(-time.Second).UnixNano()
			case "extended":
				q.Until = time.Now().Add(80 * time.Second).UnixNano()
			}
			if name == "truncated" {
				if _, err := a.Write([]byte{0, 0, 0, 2, '{'}); err != nil || a.CloseWrite() != nil {
					t.Fatal("truncated question")
				}
			} else if !writeINS01Report(a, q) {
				t.Fatal("question")
			}
			if name == "wrong-echo" || name == "trailing" || name == "cancel" {
				var p ins01SettlementProof
				deadline, _ := base.Deadline()
				if !readINS01Report(a, 4096, &p) || p.Question != q || p.Sequence != 9 || p.Nonce == ([32]byte{}) || p.Until > deadline.UnixNano() {
					t.Fatal("unbound proof")
				}
				switch name {
				case "wrong-echo":
					if !writeINS01Report(a, q.Nonce) {
						t.Fatal("echo")
					}
				case "trailing":
					if !writeINS01Report(a, p.Nonce) {
						t.Fatal("echo")
					}
					if _, err := a.Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
			}
			if err := <-done; err == nil || base.Err() != nil {
				t.Fatal("publisher failed to refuse")
			}
			if !ins01ReportEOF(a) {
				t.Fatal("publisher emitted a reply after refusal")
			}
		})
	}
}
