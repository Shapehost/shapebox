package serviceinstall

import (
	"context"
	"maps"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The caller holds DATA and protects the release and form roots throughout.
// Both digests must come from outside the installation. A successful review
// describes retained evidence only. It never advances the inventory head.
func (w upgradeIssuerWitness) reviewFailureLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, sourceManifest, receipt string) (string, error) {
	if opt == nil || !validHash(sourceManifest) || !validHash(receipt) {
		return "", ErrRecoveryRequired
	}
	f := retainedReceiptReview{files: files, manifest: sourceManifest, digest: receipt}
	releases := &interruptedReleases{opt: opt, retained: &f}
	_, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, releases, false)
	if err != nil || !releases.present || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return f.receipt.Outcome, nil
}

type retainedReceiptReview struct {
	files            upgradeFormFiles
	forms            upgradeFormScan
	manifest, digest string
	receipt          upgradegrant.UnverifiedReceipt
	restored         bool
	rollback         *rollbackReview

	// Only for an independently pinned node_unverified receipt under
	// occupied owner custody. Never substitute this for rollback review.
	confirmUnverified func(context.Context) error
}

func (f *retainedReceiptReview) capture(ctx context.Context, tail upgradeInterruptedTail) error {
	raw := tail.Records["receipt.json"]
	if len(raw) > 16<<10 || hash([]byte(raw)) != f.digest {
		return ErrRecoveryRequired
	}
	if f.rollback != nil {
		r := &f.rollback.receipt
		if !canonicalUpgradeRecord(raw, r) || !r.Valid() || tail.Pending != upgradeMarkerAbsent || r.VerifiedAt.After(time.Now().UTC()) || r.Evidence.ToGenerationSHA256 != f.rollback.generation {
			return ErrRecoveryRequired
		}
		f.receipt = r.UnverifiedReceipt
		f.restored = true
	} else if !canonicalUpgradeRecord(raw, &f.receipt) {
		return ErrRecoveryRequired
	}
	switch f.receipt.Outcome {
	case "rolled_back":
		if f.rollback == nil {
			return ErrRecoveryRequired
		}
	case "rollback_failed":
		if !upgradegrant.RollbackFailureReceipt(f.receipt).Valid() || tail.Pending != upgradeMarkerAbsent {
			return ErrRecoveryRequired
		}
		f.restored = true
	case "node_unverified":
		if !f.receipt.Valid() || tail.Pending != upgradeMarkerPresent {
			return ErrRecoveryRequired
		}
	default:
		return ErrRecoveryRequired
	}
	var err error
	f.forms, err = f.files.scan(ctx)
	return err
}

// Strip only the independently pinned receipt from a copy for prefix
// verification. Keep the complete snapshot for every subsequent recheck.
func (f *retainedReceiptReview) classify(h upgradeReplayHistory, tail upgradeInterruptedTail, initial upgradeInitialInstall, j *interruptedJournal) (upgradeDisposition, error) {
	refuse := func() (upgradeDisposition, error) { return upgradeRetainUnknown, ErrRecoveryRequired }
	manifest := initial.ManifestSHA256
	for i, a := range h.Attempts {
		if a.Outcome == "completed" {
			var p upgradeJournalPlan
			if !canonicalUpgradeRecord(j.records[j.attempts[i]]["plan.json"], &p) {
				return refuse()
			}
			manifest = p.Binding.ManifestSHA256
		}
	}
	if manifest != f.manifest {
		return refuse()
	}
	r := f.receipt
	if len(tail.Records) != len(r.Stages)+2 {
		return refuse()
	}
	last := tail.Records[r.Stages[len(r.Stages)-1]+".json"]
	var stage upgradeJournalStage
	if !canonicalUpgradeRecord(last, &stage) || stage.Binding != r.Binding || hash([]byte(last)) != r.LastStageSHA256 {
		return refuse()
	}
	tail.Records = maps.Clone(tail.Records)
	delete(tail.Records, "receipt.json")
	if f.restored {
		if checkUpgradeRollbackIntent(h, tail) != nil {
			return refuse()
		}
		if f.rollback != nil {
			return upgradeInspectBackups, nil
		}
		return upgradeRetainStateRisk, nil
	}
	result, err := classifyUpgradeInterruption(h, tail)
	if err != nil || result != upgradeRetainReopened {
		return refuse()
	}
	return result, nil
}

func (f *retainedReceiptReview) compare(ctx context.Context, tail upgradeInterruptedTail, initial upgradeInitialInstall, target upgradeJournalStamp) error {
	var plan upgradeJournalPlan
	if upgradeReviewExpired(ctx) || !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) || target.Size != plan.Binding.TargetAgentSize || tail.Proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) {
		return ErrRecoveryRequired
	}
	c := f.receipt.Evidence
	if !c.StageTimes[0].Equal(tail.Proof.IntentTime) || c.StageTimes[len(c.StageTimes)-1].After(time.Now().UTC()) {
		return ErrRecoveryRequired
	}
	e := upgradeCompletionEvidence{proof: tail.Proof, initial: initial, target: target, forms: f.forms, generation: c.ToGenerationSHA256, times: c.StageTimes}
	e.pins.manifestSHA256 = f.manifest
	expected, err := e.replacementEvidence(tail.Records, plan.Binding, f.restored)
	if err != nil || !reflect.DeepEqual(*expected, c) {
		return ErrRecoveryRequired
	}
	return nil
}
