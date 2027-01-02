//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01ReportRetryDelivery(t *testing.T) {
	node := strings.Repeat("a", 32)
	terminal := upgradegrant.Terminal{Plan: strings.Repeat("1", 64), Authorization: strings.Repeat("2", 64),
		Receipt: strings.Repeat("3", 64), Outcome: "completed"}
	ack := upgradegrant.SettlementAck{Node: node, Report: terminal}
	pin := machines.UpgradeReportObservation{Node: node, FirstSequence: 7, Report: terminal}
	for _, lose := range []bool{false, true} {
		calls := 0
		s := ins01ReportCheck{ctx: t.Context(), deliver: func(ctx context.Context, obs machines.UpgradeReportObservation, seq int64, got upgradegrant.SettlementAck) error {
			calls++
			if ctx.Err() != nil || obs != pin || got != ack || seq != 9 {
				t.Fatal("wrong delivery")
			}
			if lose {
				return errors.New("lost channel")
			}
			return nil
		}}
		mustRefuse := func(ctx context.Context, seq int64, got upgradegrant.SettlementAck) {
			t.Helper()
			if s.deliverRetry(ctx, pin, seq, got) == nil {
				t.Fatal("unexpected delivery")
			}
		}
		s.first.Store(8)
		mustRefuse(t.Context(), 9, ack)
		s.done.Store(true)
		mustRefuse(t.Context(), 9, ack)
		s.confirmed.Store(true)
		mustRefuse(t.Context(), 8, ack)
		mustRefuse(t.Context(), 10, ack)
		mustRefuse(t.Context(), 9, upgradegrant.SettlementAck{})
		stopped, cancel := context.WithCancel(t.Context())
		cancel()
		mustRefuse(stopped, 9, ack)
		if calls != 0 {
			t.Fatal("consumed channel on unrelated input")
		}
		if err := s.deliverRetry(t.Context(), pin, 9, ack); (err != nil) != lose {
			t.Fatal("unexpected result", err)
		}
		mustRefuse(t.Context(), 9, ack)
		if calls != 1 {
			t.Fatal("delivery count", calls)
		}
	}
}

func TestINS01ReportAdmission(t *testing.T) {
	var s ins01ReportCheck
	leaf := &x509.Certificate{Raw: []byte("installed")}
	sum := sha256.Sum256(leaf.Raw)
	pin := machines.UpgradeReportObservation{FirstSequence: 7, Fingerprint: hex.EncodeToString(sum[:])}
	check := func(cert *x509.Certificate, seq int64, claim, accepted bool) {
		t.Helper()
		if first, ok := s.admit(cert, pin, seq); first != claim || ok != accepted {
			t.Fatalf("sequence %d first=%v accepted=%v", seq, first, ok)
		}
	}
	other := &x509.Certificate{Raw: []byte("other")}
	check(nil, 8, false, false)
	check(other, 8, false, false)
	check(leaf, 7, false, false)
	check(leaf, 8, true, true)
	check(leaf, 9, false, false)
	s.done.Store(true)
	check(leaf, 8, false, false)
	check(other, 9, false, false)
	check(leaf, 9, false, true)
}
