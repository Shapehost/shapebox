//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package machines

import (
	"context"
	"crypto/rand"
	"math"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const (
	ins01SettlementWait    = 75 * time.Second
	ins01SettlementRequest = 8 * time.Second
)

// Each side has one end of a new, independently verified inherited
// socketpair. The nonces establish continuity in both directions. Neither
// the request nor a previous exchange can supply a settlement on its own.
type ins01SettlementQuestion struct {
	Observation UpgradeReportObservation
	Nonce       [32]byte
	Until       int64
}

type ins01SettlementProof struct {
	Question        ins01SettlementQuestion
	Nonce           [32]byte
	Sequence, Until int64
}

type ins01SettlementAnswer struct {
	Proof ins01SettlementProof
	Ack   upgradegrant.SettlementAck
}

// ReadINS01Settlement starts only after the installed supervisor has
// confirmed the initial report. It consumes conn even on refusal.
func ReadINS01Settlement(ctx context.Context, conn *net.UnixConn, obs UpgradeReportObservation) (upgradegrant.SettlementAck, error) {
	var zero upgradegrant.SettlementAck
	if conn == nil {
		return zero, ErrInvalid
	}
	defer conn.Close()
	if ctx == nil || ctx.Err() != nil || !obs.Valid() || obs.FirstSequence > math.MaxInt64-2 {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, ins01SettlementWait)
	defer cancel()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	end, _ := ctx.Deadline()
	q := ins01SettlementQuestion{Observation: obs, Until: end.UnixNano()}
	rand.Read(q.Nonce[:])
	var p ins01SettlementProof
	if q.Nonce == ([32]byte{}) || conn.SetDeadline(end) != nil || !writeINS01Report(conn, q) ||
		!readINS01Report(conn, 4096, &p) || p.Question != q || p.Sequence != obs.FirstSequence+2 ||
		p.Nonce == ([32]byte{}) || p.Nonce == q.Nonce || p.Until > q.Until {
		return zero, ErrConflict
	}
	until := time.Unix(0, p.Until)
	now := time.Now()
	var answer ins01SettlementAnswer
	if ctx.Err() != nil || !now.Before(until) || until.After(now.Add(ins01SettlementRequest)) ||
		conn.SetDeadline(until) != nil || !writeINS01Report(conn, p.Nonce) || conn.CloseWrite() != nil ||
		!readINS01Report(conn, 4096, &answer) || !ins01ReportEOF(conn) || answer.Proof != p ||
		!answer.Ack.Matches(obs.Node, obs.Report) || ctx.Err() != nil || !time.Now().Before(until) {
		return zero, ErrConflict
	}
	return answer.Ack, nil
}

// PublishINS01Settlement consumes conn for the first authenticated retry.
// The control plane must supply the ack returned by Confirm on that request,
// with the pins retained from the successful first inspection.
func PublishINS01Settlement(ctx context.Context, conn *net.UnixConn, obs UpgradeReportObservation, seq int64, ack upgradegrant.SettlementAck) error {
	if conn == nil {
		return ErrInvalid
	}
	defer conn.Close()
	if ctx == nil || ctx.Err() != nil || !obs.Valid() || obs.FirstSequence > math.MaxInt64-2 ||
		seq != obs.FirstSequence+2 || !ack.Matches(obs.Node, obs.Report) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, ins01SettlementRequest)
	defer cancel()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	end, _ := ctx.Deadline()
	var q ins01SettlementQuestion
	if conn.SetDeadline(end) != nil || !readINS01Report(conn, 4096, &q) || q.Observation != obs || q.Nonce == ([32]byte{}) {
		return ErrConflict
	}
	until := time.Unix(0, q.Until)
	now := time.Now()
	if ctx.Err() != nil || !now.Before(until) || until.After(now.Add(ins01SettlementWait)) {
		return ErrConflict
	}
	if end.Before(until) {
		until = end
	}
	p := ins01SettlementProof{Question: q, Sequence: seq, Until: until.UnixNano()}
	rand.Read(p.Nonce[:])
	var echo [32]byte
	if p.Nonce == ([32]byte{}) || p.Nonce == q.Nonce || conn.SetDeadline(until) != nil ||
		!writeINS01Report(conn, p) || !readINS01Report(conn, 256, &echo) || echo != p.Nonce || !ins01ReportEOF(conn) ||
		ctx.Err() != nil || !time.Now().Before(until) {
		return ErrConflict
	}
	if !writeINS01Report(conn, ins01SettlementAnswer{Proof: p, Ack: ack}) || conn.CloseWrite() != nil ||
		ctx.Err() != nil || !time.Now().Before(until) {
		return ErrConflict
	}
	return nil
}
