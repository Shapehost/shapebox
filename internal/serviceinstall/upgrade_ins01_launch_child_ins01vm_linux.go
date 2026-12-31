//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"
)

// The independent owner projects this fixed laboratory request from its
// checked issuance and live source snapshot. It carries no path overrides,
// private keys, session credentials, service handles or callbacks. The
// inherited launch ticket only corroborates the reconstructed input.
type ins01Instruction struct {
	Domain, Pair, Completion, Reviewed, Trust string
	Plan, Observation, Review, Issuance       string
	Enrollment                                INS01VMEnrollment
	Inventory, Issuer                         ed25519.PublicKey
	Approval                                  upgradeProjectionApproval
	Forward                                   time.Time
}

const ins01InstallerDomain = "shapebox/ins01-private-launch/v1"

func (d *ins01LaunchDraft) instruction(ctx context.Context, r ins01LaunchRequest) (ins01Instruction, error) {
	var zero ins01Instruction
	if d == nil || d.authorities == nil || d.in.protected == nil || d.in.protected(ctx) != nil ||
		!r.authorized() || r.path != ins01PlanFile || r.installation.Digest != d.scope.installation ||
		r.completion != hash([]byte(d.in.catalog.Initial.Completion)) ||
		r.enrolled.Fingerprint != d.in.enrolled || d.next.history != nil || len(d.in.rows) != 1 ||
		d.scope.node != d.in.catalog.NodeID || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	in := d.in
	out := ins01Instruction{
		Domain: ins01InstallerDomain, Pair: r.pair, Completion: r.completion, Reviewed: d.reviewed, Trust: in.trustDigest(r.installation.NodeCA.SHA256),
		Plan: d.next.Plan, Observation: d.next.Observation, Review: d.next.Review, Issuance: in.rows[0],
		Enrollment: r.enrolled, Inventory: bytes.Clone(in.catalog.Witness), Issuer: bytes.Clone(in.witness.Key), Approval: d.approval, Forward: d.scope.forward,
	}
	out.Enrollment.LeafDER = bytes.Clone(out.Enrollment.LeafDER)
	scope, err := out.authority()
	if err != nil || scope != d.scope || d.in.protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}

func (v ins01Instruction) bounded() bool {
	e, a := v.Enrollment, v.Approval
	if !INS01EligiblePair || v.Domain != ins01InstallerDomain || v.Pair != ins01LaunchPair || !validHash(v.Completion) ||
		!validHash(v.Reviewed) || !validHash(v.Trust) || len(v.Plan) == 0 || len(v.Plan) > maxJSON || len(v.Observation) == 0 || len(v.Observation) > 128<<10 ||
		len(v.Review) == 0 || len(v.Review) > maxUpgradeReview || len(v.Issuance) == 0 || len(v.Issuance) > 16384 ||
		!upgradeID.MatchString(e.Node) || e.CycleApproval != "inspect-v1,"+ins01CycleSource+","+ins01CycleAgent ||
		!validHash(e.Generation) || e.Fingerprint == ([32]byte{}) || len(e.LeafDER) == 0 || len(e.LeafDER) > 64<<10 ||
		len(v.Inventory) != ed25519.PublicKeySize || len(v.Issuer) != ed25519.PublicKeySize ||
		bytes.Equal(v.Inventory, v.Issuer) || a.Acknowledgements != (upgradeAcknowledgements{}) ||
		!validHash(a.DocumentSHA256) || a.Release.ManifestSHA256 != ins01LaunchTarget || a.Release.Version != ins01R2 ||
		!time.Now().Before(v.Forward) || v.Forward.Location() != time.UTC || !v.Forward.Add(upgradeCleanupGrace).Before(time.Now().Add(6*time.Minute)) {
		return false
	}
	return true
}
func (v ins01Instruction) authority() (upgradeLaunchScope, error) {
	var zero upgradeLaunchScope
	if !v.bounded() {
		return zero, ErrRecoveryRequired
	}
	e := v.Enrollment
	scope, err := installedLaunchScope(v.Reviewed, v.Plan, v.Observation, v.Forward)
	if err != nil || scope.intent != (writerIntentPermit{}) || scope.node != e.Node || scope.generation != e.Generation ||
		scope.dataDir != ins01InstallerData || scope.units != ([3]string{helperUnitName, nodeUnitName}) {
		return zero, ErrRecoveryRequired
	}
	return scope, nil
}

// Reopening the exact installation here keeps the issuer row, observed
// source generation, two signed packages, original plan and authority on
// the correct side of the process boundary.
func (v ins01Instruction) reconstruct(ctx context.Context, dirs ins01LaunchRoots, worker *ins01WorkerHold, exclusive func(context.Context) error, send ins01LaunchForward) (*installedChild, *ins01StageInput, string) {
	scope, err := v.authority()
	until, ok := ctx.Deadline()
	if err != nil || !ok || !until.Equal(v.Forward) || upgradeReviewExpired(ctx) || exclusive == nil || send == nil || exclusive(ctx) != nil {
		return nil, nil, "child-scope"
	}
	p, err := LoadPlan(ins01PlanFile)
	if err != nil || p.Digest != scope.installation || p.Snapshot.BootID != scope.boot || !dirs.holds(p) {
		return nil, nil, "child-installation"
	}
	in := dirs.input(p, exclusive)
	next := upgradeProposal{Plan: v.Plan, Review: v.Review, Observation: v.Observation, Clock: func() time.Time { return time.Now().UTC() }}
	step, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var source *ins01StageInput
	why := withINS01VMInstallation(step, p, ins01PlanFile, v.Pair, v.Completion, v.Enrollment,
		func(step context.Context, first ins01VMFirst, initial upgradeInitialInstall, archive upgradeReleaseArchive) string {
			r := first.review
			if !first.cycleApproved() || r.R2.Manifest != ins01LaunchTarget || r.R2.Agent != ins01LaunchAgent ||
				r.Publisher != v.Approval.Release.PublisherID || in.protected(step) != nil || first.in.protected(step) != nil {
				return "child-installation"
			}
			var entry upgradeIssuerEntry
			var doc upgradeReviewProjection
			if !canonicalUpgradeRecord(v.Issuance, &entry) || entry.Sequence != 1 || entry.Parent != first.pin.Head.SHA256 ||
				!canonicalUpgradeRecord(v.Review, &doc) || doc.Digest != v.Approval.DocumentSHA256 {
				return "child-issuance"
			}
			grant, err := verifyUpgradeAuthorization(entry.Authorization, []byte(initial.RuntimeTrust), first.pin.NodeID, time.Now())
			if err != nil || !scope.until.Before(grant.ExpiresAt) || grant.GenerationSHA256 != scope.generation ||
				grant.CPRelease != ins01R2 || grant.CPSchemaVersion != 118 || grant.PreviousRelease != ins01R1 ||
				grant.ExpiresAt.Sub(grant.IssuedAt) != 600*time.Second {
				return "child-grant"
			}
			if _, ok := r.verify(step, archive.Key, ins01R1, r.R1); !ok {
				return "child-source"
			}
			base := ins01PairDir + "/" + ins01PairBase(ins01R2)
			target := upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: archive.Key}
			source, err = prepareINS01StageInput(step, first, target)
			if err != nil || source == nil || !source.intact(step) {
				return "child-candidate"
			}
			issued := INS01VMReceipt{Reply: string(entry.Authorization)}
			reviewed, sealed, approval, ok := first.proposalPins(initial, issued, source.candidate, doc.CreatedAt, next)
			if !ok || reviewed != scope.reviewed || sealed != hash([]byte(v.Review)) || approval != v.Approval {
				return "child-pins"
			}
			if worker.retain(step, in.state, first.worker) != nil {
				return "child-worker"
			}
			protected := in.protected
			in.protected = func(ctx context.Context) error {
				if !worker.intact(ctx) || !source.intact(ctx) || protected(ctx) != nil || !source.intact(ctx) || !worker.intact(ctx) {
					return ErrRecoveryRequired
				}
				return nil
			}
			in.ca = bytes.Clone(first.in.ca)
			in.enrolled = first.in.enrolled
			in.prior = first.pin.Head
			in.rows = []string{v.Issuance}
			in.catalog = upgradeCurrentSource{Initial: initial, NodeID: first.pin.NodeID, modernSources: map[string]string{r.R1.Manifest: r.R1.Agent},
				Releases: map[string]upgradeReleaseArchive{r.R1.Manifest: archive, r.R2.Manifest: target}}
			if ins01InstallPublicWitnesses(&in, v.Reviewed, v.Trust, v.Inventory, v.Issuer, send) != nil || in.protected(step) != nil {
				return "child-trust"
			}
			return ""
		})
	if why != "" || source == nil || upgradeReviewExpired(step) || in.protected(step) != nil || in.trustDigest(p.NodeCA.SHA256) != v.Trust {
		if source != nil {
			source.close()
		}
		if ins01ChildFailure(why) {
			return nil, nil, why
		}
		return nil, nil, "child-continuity"
	}
	a := installedUpgradeAttempt{source: source.source, opt: dirs.forms.opt, units: dirs.forms.units, config: dirs.forms.config, exclusive: in.protected,
		observation: &installerObservation{input: in.cloneTrust()}}
	return &installedChild{scope: scope, attempt: a, path: scope.dataDir, witness: in.witness, source: in.catalog, prior: in.prior, rows: in.rows, next: next, approval: v.Approval}, source, ""
}
