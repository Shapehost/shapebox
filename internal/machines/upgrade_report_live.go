package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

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

// Only the trusted installation inspector may call commit, synchronously,
// under its DATA, unit and configuration locks. Pass its bounded lifetime
// and digest of the original service_upgrade bytes, never a JSONB echo.
type upgradeReportCommit func(context.Context, string, upgradeCompletionReview) error
type upgradeReportReviewer func(context.Context, enrollment.Node, []byte, upgradeReportCommit) error

// Commit may have succeeded. Withhold acknowledgement and use the exact
// retained outcome on a fresh authenticated heartbeat to resolve delivery.
var errUpgradeReportUnconfirmed = errors.New("upgrade report settlement unconfirmed")

// The caller supplies the live mTLS leaf and independent installation pins.
// A nonzero Node means ordinary liveness committed even if comparison fails.
// A nil reviewer permits only a lookup of a previously committed outcome.
// The independent reviewer must hold its installation observations valid
// through commit. Never select authority from a heartbeat or an inventory row.
func acceptUpgradeReport(ctx context.Context, db *sql.DB, leaf *x509.Certificate, seq int64, raw []byte, install, publicKey string, review upgradeReportReviewer) (enrollment.Node, upgradegrant.SettlementAck, error) {
	var zero upgradegrant.SettlementAck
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
	ack, err := compareAcceptedUpgradeReport(ctx, db, peer, n, seq, raw, install, publicKey, review)
	return n, ack, err
}

// Both paths compare the authenticated heartbeat that already committed.
// Keep the original capability bytes separate from the normalized inventory.
func compareAcceptedUpgradeReport(ctx context.Context, db *sql.DB, peer *x509.Certificate, n enrollment.Node, seq int64, raw []byte, install, publicKey string, review upgradeReportReviewer) (upgradegrant.SettlementAck, error) {
	var zero upgradegrant.SettlementAck
	var err error
	terminal, generation, body, ok := upgradegrant.ParseTerminalCapabilities(raw)
	if !ok {
		return zero, ErrInvalid
	}
	if n.LastHeartbeat == nil || n.Sequence != seq {
		return zero, ErrConflict
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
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
		err = withUpgradeReportReview(ctx, observed, body, review, func(step context.Context, r upgradeCompletionReview) error {
			if r.Node != n.ID || r.LastSequence != seq || r.Head.InstallSHA256 != install || r.Head.PublicKey != publicKey || r.Generation != generation || r.Report != report {
				return ErrConflict
			}
			r.HeartbeatAt, r.Capabilities = pin.at, raw
			return settleCompletedUpgrade(step, db, peer, r)
		})
	}
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil {
		return zero, errors.Join(errUpgradeReportUnconfirmed, ctx.Err())
	}
	return upgradegrant.SettlementAck{Node: n.ID, Report: terminal}, nil
}

// The reviewer must keep its observation valid until commit returns, then
// recheck it before reporting success. Neither a nil reviewer result nor a
// successful database write alone authorizes an acknowledgement.
func withUpgradeReportReview(ctx context.Context, n enrollment.Node, body []byte, review upgradeReportReviewer, settle func(context.Context, upgradeCompletionReview) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	digest := upgradeHistoryHash(body)
	var until time.Time
	store := func(locked context.Context, exact string, r upgradeCompletionReview) error {
		if locked == nil || exact != digest {
			return ErrConflict
		}
		end, ok := locked.Deadline()
		if !ok || !time.Now().Before(end) {
			return ErrConflict
		}
		// Observation loss must interrupt a database wait. Never let the
		// inspector substitute its context for the authenticated request.
		step, stop := context.WithDeadline(ctx, end)
		defer stop()
		unbind := context.AfterFunc(locked, stop)
		defer unbind()
		if err := locked.Err(); err != nil {
			return err
		}
		if err := step.Err(); err != nil {
			return err
		}
		if err := settle(step, r); err != nil {
			return err
		}
		until = r.ReviewUntil
		if end.Before(until) {
			until = end
		}
		if err := locked.Err(); err != nil {
			return err
		}
		return step.Err()
	}

	var claimed atomic.Bool
	done := make(chan error, 1)
	commit := func(locked context.Context, exact string, r upgradeCompletionReview) error {
		if !claimed.CompareAndSwap(false, true) {
			cancel(ErrConflict)
			return ErrConflict
		}
		err := store(locked, exact, r)
		done <- err
		return err
	}
	reviewErr := review(ctx, n, bytes.Clone(body), commit)
	// Close an unused continuation before returning, including on refusal.
	if claimed.CompareAndSwap(false, true) {
		if reviewErr != nil {
			return reviewErr
		}
		return ErrConflict
	}
	select {
	case err := <-done:
		if err != nil {
			reviewErr = err // A reviewer cannot suppress a storage refusal.
		}
	default:
		// A detached call broke the lock contract. Cancel and drain it
		// before releasing request state, even if it raced a commit.
		cancel(ErrConflict)
		<-done
		return errors.Join(errUpgradeReportUnconfirmed, ErrConflict)
	}
	if reviewErr == nil {
		reviewErr = context.Cause(ctx)
	}
	if reviewErr == nil && !time.Now().Before(until) {
		reviewErr = context.DeadlineExceeded
	}
	if reviewErr != nil && !until.IsZero() {
		return errors.Join(errUpgradeReportUnconfirmed, reviewErr)
	}
	return reviewErr
}
