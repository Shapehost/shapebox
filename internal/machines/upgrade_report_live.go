package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// This result stays private until a delivery protocol is approved. It
// identifies the same committed outcome across different heartbeat attempts.
type upgradeReportAck struct {
	Node   string
	Report upgradeReportRetry
}

type upgradeInventoryPin struct {
	sequence   int64
	at         time.Time
	generation string
	raw        []byte
}

// Called with the authenticated node locked. Compare the entire inventory
// only after checking the original bytes for duplicate and ambiguous names.
func (p upgradeInventoryPin) check(ctx context.Context, tx *sql.Tx, node string) error {
	if p.at.IsZero() || p.at.Nanosecond()%1000 != 0 {
		return ErrConflict
	}
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM nodes
 WHERE id=$1 AND last_sequence=$2 AND last_heartbeat_at=$3 AND last_heartbeat_at<=clock_timestamp()
 AND reported_generation=$4 AND capabilities=$5::jsonb)`, node, p.sequence, p.at, p.generation, string(p.raw)).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}

// The caller supplies the live mTLS leaf and independent installation pins.
// A nonzero Node means ordinary liveness committed even if comparison fails.
// A nil reviewer permits only a lookup of a previously committed outcome.
// The independent reviewer must hold its installation observations valid
// through commit. Never select authority from a heartbeat or an inventory row.
func acceptUpgradeReport(ctx context.Context, db *sql.DB, leaf *x509.Certificate, seq int64, raw []byte, install, publicKey string, review func(context.Context, enrollment.Node, []byte) (upgradeCompletionReview, error)) (enrollment.Node, upgradeReportAck, error) {
	var zero upgradeReportAck
	if ctx == nil || db == nil || leaf == nil || len(leaf.Raw) == 0 || len(leaf.Raw) > 16<<10 || len(raw) > 16<<10 {
		return enrollment.Node{}, zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	peer := &x509.Certificate{Raw: bytes.Clone(leaf.Raw)}
	raw = bytes.Clone(raw)
	n, err := enrollment.NewStore(db, nil).Heartbeat(ctx, peer, seq, raw)
	if err != nil {
		return enrollment.Node{}, zero, err
	}
	terminal, generation, body, ok := upgradegrant.ParseTerminalCapabilities(raw)
	if !ok {
		return n, zero, ErrInvalid
	}
	if n.LastHeartbeat == nil || n.Sequence != seq {
		return n, zero, ErrConflict
	}
	if ctx.Err() != nil {
		return n, zero, ctx.Err()
	}
	pin := upgradeInventoryPin{seq, *n.LastHeartbeat, generation, raw}
	report := upgradeReportRetry(terminal)
	if review == nil {
		err = checkCompletedUpgradeRetry(ctx, db, n.ID, peer, install, publicKey, report, &pin)
	} else {
		observed := n
		at := pin.at
		observed.LastHeartbeat = &at
		observed.Capabilities = bytes.Clone(n.Capabilities)
		r, e := review(ctx, observed, body)
		if e != nil {
			return n, zero, e
		}
		if r.Node != n.ID || r.LastSequence != seq || r.Head.InstallSHA256 != install || r.Head.PublicKey != publicKey || r.Generation != generation || r.Report != report {
			return n, zero, ErrConflict
		}
		r.HeartbeatAt, r.Capabilities = pin.at, raw
		err = settleCompletedUpgrade(ctx, db, peer, r)
	}
	if err != nil {
		return n, zero, err
	}
	if ctx.Err() != nil {
		return n, zero, ctx.Err()
	}
	return n, upgradeReportAck{Node: n.ID, Report: report}, nil
}
