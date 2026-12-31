//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// This is a separate, one-use laboratory scope. No approval from an
// inspection, login rehearsal or writer slot can select an installed launch.
// Exact reviewed test releases must also pass the normal signature, floor,
// installation, projection and journal checks.
const (
	ins01LaunchPair   = "099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7"
	ins01LaunchTarget = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"
	ins01LaunchAgent  = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01LaunchDomain = "shapebox/ins01-ordinary-launch-test/v1\x00"
)

type ins01LaunchApproval struct {
	Actor, Class, KeySHA256, TargetPolicySHA256 string
	Proposal                                    machines.UpgradeAuthorizationInput
}

type ins01LaunchRequest struct {
	installation           Plan
	path, pair, completion string
	enrolled               INS01VMEnrollment
	approved               ins01LaunchApproval
	review, permit         string
	read                   func(context.Context, string, string, string) ([]string, error)
}

func (r ins01LaunchRequest) authorized() bool {
	e, a := r.enrolled, r.approved
	q := a.Proposal
	if r.read == nil || r.pair != ins01LaunchPair || !validHash(r.completion) || !validHash(e.Generation) ||
		e.Fingerprint == ([32]byte{}) || !upgradeID.MatchString(e.Node) ||
		e.CycleApproval != "inspect-v1,"+ins01CycleSource+","+ins01CycleAgent ||
		q.NodeID != e.Node || q.GenerationSHA256 != e.Generation || q.InstallSHA256 != r.completion || q.ManifestSHA256 != ins01LaunchTarget ||
		!upgradeID.MatchString(q.PolicyID) || q.ValiditySeconds != 600 || !upgradeID.MatchString(a.Actor) || a.Class != "ii" ||
		!validHash(a.KeySHA256) || a.KeySHA256 == hash(nil) || !validHash(a.TargetPolicySHA256) || !validHash(r.review) {
		return false
	}
	raw, err := json.Marshal(a)
	return err == nil && hash(raw) == r.review && r.permit == hash([]byte(ins01LaunchDomain+r.pair+r.completion+e.Generation+r.review))
}

// Reconstruct the sole approval from committed SQL. The launcher never
// receives a cookie, a request key, an execution key or a caller-selected
// grant. A second row (including a later cancellation) is terminal.
func (r ins01LaunchRequest) issued(ctx context.Context, first ins01VMFirst, initial upgradeInitialInstall, until time.Time) (INS01VMReceipt, string, error) {
	var zero INS01VMReceipt
	pin, q, a := first.pin, r.approved.Proposal, r.approved
	if upgradeReviewExpired(ctx) || !r.authorized() || !first.cycleApproved() || first.review.R2.Manifest != ins01LaunchTarget ||
		first.review.R2.Agent != ins01LaunchAgent || pin.NodeID != q.NodeID || pin.InstallReceiptSHA256 != r.completion ||
		pin.Head != initialUpgradeIssuerHead(pin.NodeID, r.completion) || hash([]byte(initial.Completion)) != r.completion {
		return zero, "", ErrRecoveryRequired
	}
	read := func(step context.Context) ([]string, error) {
		if upgradeReviewExpired(step) {
			return nil, ErrRecoveryRequired
		}
		rows, err := r.read(step, pin.NodeID, pin.InstallReceiptSHA256, pin.ExecutionPublicKey)
		if err != nil || len(rows) != 1 || len(rows[0]) > maxJSON || upgradeReviewExpired(step) {
			return nil, ErrRecoveryRequired
		}
		return []string{rows[0]}, nil
	}
	rows, err := read(ctx)
	var entry upgradeIssuerEntry
	if err != nil || !canonicalUpgradeRecord(rows[0], &entry) || entry.AdminID != a.Actor || entry.RequestKeySHA256 != a.KeySHA256 ||
		entry.Sequence != 1 || entry.Parent != pin.Head.SHA256 {
		return zero, "", ErrRecoveryRequired
	}
	grant, err := verifyUpgradeAuthorization(entry.Authorization, []byte(initial.RuntimeTrust), pin.NodeID, time.Now())
	manifest, encodeErr := json.Marshal(grant.Artifacts)
	if err != nil || encodeErr != nil || hash(manifest) != a.TargetPolicySHA256 || grant.Artifacts.Helper != ins01LaunchAgent || grant.Class != "ii" || grant.StoppedMachines != 0 || grant.CPRelease != ins01R2 || grant.PreviousRelease != ins01R1 ||
		grant.CPSchemaVersion != 118 || grant.GenerationSHA256 != q.GenerationSHA256 || grant.ManifestSHA256 != q.ManifestSHA256 ||
		grant.PolicyID != q.PolicyID || grant.ExpiresAt.Sub(grant.IssuedAt) != 600*time.Second || !until.Before(grant.ExpiresAt) ||
		!time.Now().Before(until) || upgradeReviewExpired(ctx) {
		return zero, "", ErrRecoveryRequired
	}
	return INS01VMReceipt{Actor: a.Actor, KeySHA256: a.KeySHA256, Proposal: q, Reply: string(entry.Authorization), Read: read}, rows[0], nil
}
