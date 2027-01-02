//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01SettlementDelivery forwards one authenticated retry to the
// supervisor that retains the original installation.
type INS01SettlementDelivery func(context.Context, machines.UpgradeReportObservation, int64, upgradegrant.SettlementAck) error

// StartINS01ReportInspection takes one registration over a separate,
// inherited socket from the installed supervisor. Neither an HTTP request
// nor a stored inventory can select a first-settlement inspector.
func StartINS01ReportInspection(parent context.Context, handler http.Handler, conn *net.UnixConn, deliver INS01SettlementDelivery) (func(), error) {
	h, ok := handler.(*Handler)
	if !ok || h == nil || !h.secure || h.service == nil || !h.machines.SharesDatabase(h.service.Database()) ||
		!h.enrollment.SharesDatabase(h.service.Database()) || conn == nil || parent == nil || parent.Err() != nil {
		return nil, machines.ErrInvalid
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		stream, err := machines.ReceiveINS01ReportInspection(ctx, conn)
		if err != nil {
			conn.Close()
			return
		}
		pin := stream.Observation()
		reader, err := h.machines.NewUpgradeSettlementReader(pin.Node, pin.Head.InstallSHA256, pin.Head.PublicKey)
		if err != nil {
			conn.Close()
			return
		}
		check := &ins01ReportCheck{ctx: ctx, conn: conn, stream: stream, reader: reader, deliver: deliver}
		if h.registerUpgradeSettlement(pin.Node, upgradeSettlementCheck{8 * time.Second, check.confirm}) != nil {
			conn.Close()
			return
		}
		<-ctx.Done()
		conn.Close()
	}()
	return func() { cancel(); <-done }, nil
}

type ins01ReportCheck struct {
	ctx       context.Context
	conn      *net.UnixConn
	stream    *machines.INS01ReportStream
	reader    *machines.UpgradeSettlementReader
	first     atomic.Int64
	done      atomic.Bool
	deliver   INS01SettlementDelivery
	confirmed atomic.Bool
	sent      atomic.Bool
}

// Losing the first reply still permits ordinary readback. Only a separate
// authenticated retry after a confirmed first exchange can retire a marker.
func (s *ins01ReportCheck) deliverRetry(ctx context.Context, pin machines.UpgradeReportObservation, seq int64, ack upgradegrant.SettlementAck) error {
	if s.deliver == nil || !s.confirmed.Load() || !s.done.Load() ||
		s.first.Load()-pin.FirstSequence != 1 || seq-s.first.Load() != 1 ||
		!ack.Matches(pin.Node, pin.Report) || ctx.Err() != nil || s.ctx.Err() != nil ||
		!s.sent.CompareAndSwap(false, true) {
		return machines.ErrConflict
	}
	return s.deliver(ctx, pin, seq, ack)
}

// Reject a different (even concurrently valid) certificate before claiming
// the single inspection. No retry can read through an in-flight post-check.
func (s *ins01ReportCheck) admit(leaf *x509.Certificate, pin machines.UpgradeReportObservation, seq int64) (first, ok bool) {
	if leaf == nil || len(leaf.Raw) == 0 || seq <= pin.FirstSequence {
		return false, false
	}
	fp := sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(fp[:]) != pin.Fingerprint {
		return false, false
	}
	if s.first.CompareAndSwap(0, seq) {
		return true, true
	}
	return false, s.done.Load() && seq > s.first.Load()
}

// The first matching heartbeat invokes the inspector exactly once. A
// subsequent heartbeat can only read an already retained outcome, including
// after a lost reply. Never resubmit liveness or reopen the original grant.
func (s *ins01ReportCheck) confirm(ctx context.Context, leaf *x509.Certificate, node enrollment.Node, seq int64, raw []byte) (upgradegrant.SettlementAck, error) {
	var zero upgradegrant.SettlementAck
	pin := s.stream.Observation()
	terminal, generation, _, ok := upgradegrant.ParseTerminalCapabilities(raw)
	if !ok || node.ID != pin.Node || generation != pin.Generation || terminal != pin.Report || ctx.Err() != nil || s.ctx.Err() != nil {
		return zero, machines.ErrConflict
	}
	first, ok := s.admit(leaf, pin, seq)
	if !ok {
		return zero, machines.ErrConflict
	}
	if !first {
		ack, err := s.reader.Confirm(ctx, leaf, node, seq, raw)
		if err != nil || !ack.Matches(pin.Node, pin.Report) || ctx.Err() != nil || s.ctx.Err() != nil {
			return zero, machines.ErrConflict
		}
		log.Printf("INS01 matched retained report sequence=%d receipt=%s", seq, ack.Report.Receipt)
		if s.deliver != nil && s.deliverRetry(ctx, pin, seq, ack) == nil {
			log.Printf("INS01 forwarded authenticated retry sequence=%d receipt=%s", seq, ack.Report.Receipt)
		}
		return ack, nil
	}
	defer s.done.Store(true)
	defer s.conn.Close()
	ack, err := s.reader.ConfirmInspected(ctx, leaf, node, seq, raw, pin, s.stream.Inspect)
	if err != nil || !ack.Matches(pin.Node, pin.Report) || s.stream.Finish(ctx, ack) != nil || ctx.Err() != nil || s.ctx.Err() != nil {
		log.Print("INS01 first settlement unconfirmed")
		return zero, machines.ErrConflict
	}
	s.confirmed.Store(true)
	log.Printf("INS01 confirmed installed report sequence=%d receipt=%s", seq, ack.Report.Receipt)
	return ack, nil
}
