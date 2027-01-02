package machines

import (
	"bytes"
	"context"
	"crypto/x509"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeReportObservation comes from the independently authenticated
// installation supervisor. FirstSequence identifies the pending heartbeat
// of the replacement. Its terminal report must arrive on a later heartbeat.
type UpgradeReportObservation struct {
	Node, Fingerprint, Generation string
	Head                          UpgradeIssuerHead
	Report                        upgradegrant.Terminal
	FirstSequence                 int64
}

// Valid checks structure only. Never select these pins from a node request.
func (o UpgradeReportObservation) Valid() bool {
	return commandID.MatchString(o.Node) && commandHash.MatchString(o.Fingerprint) &&
		commandHash.MatchString(o.Generation) && validHeartbeatHead(o.Head) &&
		o.Report.Valid() && o.FirstSequence > 0 && o.FirstSequence < math.MaxInt64
}

// UpgradeReportInspection receives the original service_upgrade bytes.
// The trusted inspector must synchronously call commit once under its
// installation locks with the SHA-256 of those bytes, the independently
// verified grant envelope and the exact receipt. Cancel the bounded lock
// context on observation loss and recheck the installation after commit.
type UpgradeReportInspection func(ctx context.Context, report []byte,
	commit func(locked context.Context, digest string, envelope, receipt []byte) error) error

// ConfirmInspected attempts first settlement after enrollment.Heartbeat has
// committed. Supply the verified mTLS leaf, accepted node and original
// capabilities from that same request. A failed post-check can follow a
// successful commit. Use Confirm on a fresh heartbeat to resolve a lost reply.
func (r *UpgradeSettlementReader) ConfirmInspected(ctx context.Context, leaf *x509.Certificate, n enrollment.Node, seq int64, raw []byte, observed UpgradeReportObservation, inspect UpgradeReportInspection) (upgradegrant.SettlementAck, error) {
	var zero upgradegrant.SettlementAck
	if ctx == nil || r == nil || r.db == nil || leaf == nil || len(leaf.Raw) == 0 || len(leaf.Raw) > 16<<10 ||
		len(raw) == 0 || len(raw) > 16<<10 || inspect == nil || !observed.Valid() {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	peer := &x509.Certificate{Raw: bytes.Clone(leaf.Raw)}
	raw = bytes.Clone(raw)
	// Refuse an unrelated report before consuming a live inspection.
	terminal, generation, _, ok := upgradegrant.ParseTerminalCapabilities(raw)
	if !ok {
		return zero, ErrInvalid
	}
	if n.ID != r.node || observed.Node != r.node || observed.Fingerprint != upgradeHistoryHash(peer.Raw) ||
		observed.Head.InstallSHA256 != r.install || observed.Head.PublicKey != r.publicKey ||
		seq <= observed.FirstSequence || terminal != observed.Report || generation != observed.Generation {
		return zero, ErrConflict
	}

	review := func(step context.Context, _ enrollment.Node, body []byte, commit upgradeReportCommit) error {
		return inspect(step, body, func(locked context.Context, digest string, envelope, receipt []byte) error {
			return commit(locked, digest, upgradeCompletionReview{
				Node: observed.Node, Fingerprint: observed.Fingerprint, Generation: observed.Generation,
				LastSequence: seq, Head: observed.Head, Report: upgradeReportRetry(observed.Report),
				Envelope: envelope, Receipt: receipt, ReviewUntil: until,
			})
		})
	}
	return compareAcceptedUpgradeReport(ctx, r.db, peer, n, seq, raw, r.install, r.publicKey, review)
}
