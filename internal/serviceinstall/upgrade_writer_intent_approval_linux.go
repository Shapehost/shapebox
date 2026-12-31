package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/release"
)

// The independent owner supplies every field before the comparison. The
// operator's no-rollback acknowledgement alone cannot select this scope.
// No conversion to a launch scope, ticket, grant or recovery pin exists.
type writerIntentApproval struct {
	intentOnly                 bool
	source                     upgradeReleasePin
	sourceAgent, targetAgent   string
	operator                   upgradeProjectionApproval
	signature, sealed, journal string
	observation, trust         string
	prior, head                upgradeIssuerHead
	forward                    time.Time
}

type writerIntentCommitment struct{ digest string }

// Keep the complete review in a separate domain. Only the owner can
// provision the expected commitment. Never take it from the candidate.
func (a writerIntentApproval) commitment() writerIntentCommitment {
	target := a.operator.Release
	if !a.intentOnly || a.operator.Acknowledgements != (upgradeAcknowledgements{NoAutomaticRollback: true}) ||
		a.prior.Count < 0 || a.head.Count < 1 || a.head.Count > 1024 || a.prior.Count > a.head.Count ||
		a.forward.IsZero() || a.forward.Location() != time.UTC {
		return writerIntentCommitment{}
	}
	for _, s := range []string{a.source.ManifestSHA256, a.source.PublisherID, a.sourceAgent, target.ManifestSHA256,
		target.PublisherID, a.targetAgent, a.operator.DocumentSHA256, a.signature, a.sealed, a.journal,
		a.observation, a.trust, a.prior.SHA256, a.head.SHA256} {
		if len(s) != 64 || !validHash(s) || s == strings.Repeat("0", 64) || s == hash(nil) {
			return writerIntentCommitment{}
		}
	}
	order, err := release.CompareVersions(a.source.Version, target.Version)
	if err != nil || order >= 0 || a.source.ManifestSHA256 == target.ManifestSHA256 || a.sourceAgent == a.targetAgent {
		return writerIntentCommitment{}
	}
	raw, err := json.Marshal([]any{"shapebox/upgrade-writer-intent-only/v1", a.source, a.sourceAgent, a.operator,
		a.targetAgent, a.signature, a.sealed, a.journal, a.observation, a.trust, a.prior, a.head, a.forward, a.forward.Add(upgradeCleanupGrace)})
	if err != nil {
		return writerIntentCommitment{}
	}
	return writerIntentCommitment{hash(raw)}
}

// Compare already authenticated facts under the owner's protection. Pins,
// issuer head and release signature digest must come from the independent
// locked review. This does no I/O, calls no witness or clock callback and
// cannot establish exclusive ownership, currentness or intent publication.
type writerIntentReview struct {
	input     installedObservationInput
	pins      upgradeHistoryPins
	head      upgradeIssuerHead
	signature string
	proposal  upgradeProposal
	forward   time.Time
}

func (c writerIntentCommitment) matches(owner context.Context, lost <-chan struct{}, now time.Time, a writerIntentApproval, r writerIntentReview) bool {
	// The owner must close lost irrevocably on any lapse, including a
	// failed live guard. A matching sample has no lifetime beyond this call.
	held := func() bool {
		if lost == nil || upgradeReviewExpired(owner) || now.IsZero() || !now.Before(r.forward) || !time.Now().Before(r.forward) {
			return false
		}
		end, ok := owner.Deadline()
		select {
		case <-lost:
			return false
		case <-owner.Done():
			return false
		default:
			return ok && !end.Before(r.forward.Add(upgradeCleanupGrace))
		}
	}
	in, pins, next := r.input, r.pins, r.proposal
	if !held() || c.digest == "" || c != a.commitment() || r.forward != a.forward || in.protected == nil || in.stages != nil ||
		in.prior != a.prior || r.head != a.head || r.signature != a.signature || pins.sourceWithoutCompat || !pins.sourceHelperStartWritesState ||
		next.history != nil || next.Clock == nil || len(next.Plan) > maxJSON || len(next.Observation) > 128<<10 || len(next.Review) > maxUpgradeReview ||
		hash([]byte(next.Plan)) != a.journal || hash([]byte(next.Observation)) != a.observation || hash([]byte(next.Review)) != a.sealed {
		return false
	}
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	var doc upgradeReviewProjection
	if !next.canonicalRecords(&plan, &e) || e.Compat == nil || !e.Compat.Record.HelperStartWritesState ||
		decode([]byte(next.Review), &doc) != nil || doc.Digest != a.operator.DocumentSHA256 || doc.CreatedAt.Location() != time.UTC ||
		doc.CreatedAt.IsZero() || doc.CreatedAt.After(now) || !pins.matches(e) || in.trustDigest(e.Installed.NodeCA.SHA256) != a.trust {
		return false
	}
	b, grant := plan.Binding, plan.Authorization.Payload
	s, target := in.catalog, a.operator.Release
	// The separate approval covers an intent comparison only. Never
	// populate the controlled-rollback list from that approval. A prior
	// approval in the catalog cannot name a different executable.
	if agent, exists := s.modernSources[pins.manifestSHA256]; exists && agent != a.sourceAgent {
		return false
	}
	o := stageObserver{reviewed: a.journal, evidence: e}
	if !b.AcknowledgeNoAutomaticRollback || b.AcknowledgeDowngrade || b.AcknowledgeStopped || grant.StoppedMachines != 0 ||
		!o.acceptsProposal(next.Plan, s.NodeID, doc.CreatedAt) || !o.acceptsProposal(next.Plan, s.NodeID, now) ||
		a.forward.After(grant.ExpiresAt) || e.CertificateExpires.Before(a.forward.Add(30*time.Minute)) ||
		string(e.RuntimeTrust) != s.Initial.RuntimeTrust || pins.release != a.source.Version || pins.manifestSHA256 != a.source.ManifestSHA256 ||
		s.rollbackSource.manifest == pins.manifestSHA256 || a.sourceAgent != e.Installed.Agent.SHA256 ||
		a.targetAgent != b.TargetAgentSHA256 || target.ManifestSHA256 != b.ManifestSHA256 || target.Version != e.Manifest.Version ||
		target.PublisherID != e.Manifest.KeyID || !fsidentity.ValidUUID(e.Host.BootID) || !fsidentity.ValidUUID(e.Host.FilesystemUUID) ||
		e.Host.DataDevice == 0 || e.Host.DataDevice != e.Installed.Snapshot.DataDevice || e.Host.DataDir != e.Installed.Config.Installer.DataDir {
		return false
	}
	roles := upgradeIssuerResponder{
		prior: upgradeIssuerStatement{NodeID: e.NodeID, Trust: hash(e.RuntimeTrust)}, trust: s.Initial.RuntimeTrust,
		key: [32]byte(in.witness.Key), journal: [32]byte(s.Witness),
	}
	for _, pin := range []upgradeReleasePin{a.source, target} {
		archive, ok := s.Releases[pin.ManifestSHA256]
		if !ok || !archive.independent(pins.nonPublishers) || release.KeyID(archive.Key) != pin.PublisherID {
			return false
		}
		roles.publishers = append(roles.publishers, [32]byte(archive.Key))
	}
	// Legacy sources were refused above. Apply the same modern history
	// checks as pins.target to the target and preflight derived here,
	// never to fields from the supplied review. Rebuild on every guard.
	digests := release.Digests{ManifestSHA256: target.ManifestSHA256, SignatureSHA256: r.signature}
	projection, from, err := deriveUpgradeReview(e, b, grant, digests, s.Initial)
	if err != nil || !pins.permitsAgents(e.Installed.Agent.SHA256, projection.Target.Agent.SHA256) ||
		from != pins.installedPreflightSHA256 || !roles.independent(owner) {
		return false
	}
	sealed, err := projection.seal(doc.CreatedAt)
	if err != nil || sealed != next.Review || len(s.Initial.Completion) == 0 {
		return false
	}
	used := maps.Clone(e.Consumed)
	used[b.AuthorizationSHA256] = grant.ID
	return verifyUpgradeIssuerHistory(e.NodeID, hash([]byte(s.Initial.Completion)), e.RuntimeTrust, in.prior, r.head, in.rows, used) == nil && held()
}
