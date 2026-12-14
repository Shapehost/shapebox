package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// Retain these pins independently of DATA, the database and both witnesses.
// A missing issuer record cannot supply the initial checkpoint.
type upgradeGenesisPin struct {
	NodeID, InstallReceiptSHA256, ExecutionPublicKey string
	Head                                             upgradeIssuerHead
}

// An offline observation only. This neither registers the installation nor
// grants authority to issue or execute an upgrade.
type upgradeGenesisEligibility struct {
	upgradeGenesisPin
	KeyID, GenerationSHA256                   string
	ObservedAt, CheckedAt, CertificateExpires time.Time
}

// Read these from the protected installation and running helper, never
// from the request or either witness. Authenticate the enrolled certificate
// and its node ID before returning its expiry.
type upgradeGenesisObservation struct {
	NodeID, RuntimeTrustSHA256 string
	CertificateExpires         time.Time
	Host                       installer.Snapshot
	Helper                     hostruntime.GenerationObservation
}

type upgradeGenesisProbe struct {
	Clock   func() time.Time
	Observe func(context.Context) (upgradeGenesisObservation, error)
}

// The caller must hold the installer lock and supply an exhaustive scanner
// over pinned DATA, including its pending marker and exact complete.json.
func (w upgradeIssuerWitness) verifyGenesis(ctx context.Context, s upgradeCurrentSource, scan upgradeScanner, pin upgradeGenesisPin, rows []string, probe upgradeGenesisProbe) (upgradeGenesisEligibility, error) {
	var zero upgradeGenesisEligibility
	if upgradeReviewExpired(ctx) || probe.Clock == nil || probe.Observe == nil || scan == nil || rows == nil || len(rows) != 0 ||
		!upgradeID.MatchString(pin.NodeID) || pin.NodeID != s.NodeID ||
		len(s.Initial.Completion) > maxJSON || pin.InstallReceiptSHA256 != hash([]byte(s.Initial.Completion)) ||
		pin.Head != initialUpgradeIssuerHead(pin.NodeID, pin.InstallReceiptSHA256) {
		return zero, ErrRecoveryRequired
	}
	var trust runtimeTrustDocument
	if len(s.Initial.RuntimeTrust) > maxJSON || decode([]byte(s.Initial.RuntimeTrust), &trust) != nil ||
		trust.NodeID != pin.NodeID || trust.PublicKey != pin.ExecutionPublicKey {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var generation string
	var observed, expires, checked time.Time
	// The witness review authenticates the original installation, runtime
	// trust and publisher archive. With no accepted records it also requires
	// explicit empty proofs from both inventory challenges.
	empty := func(snapshot upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		if snapshot.InstallReceiptSHA256 != pin.InstallReceiptSHA256 || snapshot.HeadSHA256 != pin.InstallReceiptSHA256 {
			return nil, ErrRecoveryRequired
		}
		attempted := false
		used, err := scan(snapshot, func(map[string]string) (upgradeReplayAttempt, error) {
			attempted = true
			return upgradeReplayAttempt{}, ErrRecoveryRequired
		})
		if err != nil || attempted || used == nil || len(used) != 0 {
			return nil, ErrRecoveryRequired
		}
		// Both witness challenges bracket the probe. Retain only scalar
		// results before later callbacks can reuse observation buffers.
		plan, err := ParsePlan([]byte(s.Initial.Plan))
		if err != nil || plan.Config.Runtime == nil || plan.RuntimeTrust == nil || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		start := probe.Clock().Round(0)
		if start.IsZero() || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		o, err := probe.Observe(ctx)
		if err != nil || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		if o.Host.ObservedAt.Before(start) || o.NodeID != pin.NodeID ||
			o.RuntimeTrustSHA256 != plan.RuntimeTrust.SHA256 || !o.Helper.Valid() {
			return nil, ErrRecoveryRequired
		}
		// Check the complete observation before another callback can
		// reuse its buffers. Bound its timestamp with the local clock.
		if checkUpgradeHost(plan, o.Host, o.Helper.Generation, o.CertificateExpires, o.Host.ObservedAt) != nil {
			return nil, ErrRecoveryRequired
		}
		// Compare wall times throughout. A rollback after the probe must
		// never restore a certificate's minimum remaining lifetime.
		observed = o.Host.ObservedAt.UTC()
		generation, expires = o.Helper.SHA256, o.CertificateExpires.UTC()
		checked = probe.Clock().Round(0)
		if checked.Before(o.Host.ObservedAt) || expires.Before(checked.Add(30*time.Minute)) || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		return used, nil
	}
	head, err := w.verify(ctx, s, empty, pin.Head, rows)
	if err != nil || head != pin.Head || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	now := probe.Clock().Round(0)
	if now.Before(checked) || expires.Before(now.Add(30*time.Minute)) || generation == "" || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return upgradeGenesisEligibility{
		upgradeGenesisPin: pin, KeyID: executiongrant.KeyIDFor(pin.ExecutionPublicKey), GenerationSHA256: generation,
		ObservedAt: observed, CheckedAt: now.UTC(), CertificateExpires: expires,
	}, nil
}
