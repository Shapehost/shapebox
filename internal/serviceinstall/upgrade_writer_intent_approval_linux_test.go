package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

// Signed test archives and grant, synthetic owner protection and issuer
// position. A comparison must never try to acquire authority itself.
func writerIntentFixture(t *testing.T) (writerIntentApproval, writerIntentReview, time.Time) {
	t.Helper()
	f := newUpgradeFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	p := &f.e.Installed
	p.NodeCA.SHA256 = hash([]byte(admissionFixtureCA))
	p.Config.ResourceEnvelope = false
	p.Snapshot.DataDevice = 7
	*p = sealFixture(*p)
	p.CreatedAt, p.Snapshot.ObservedAt = now.Add(-time.Hour), now.Add(-time.Hour)
	p.Digest = planHash(*p)
	f.e.Host = p.Snapshot
	f.e.Host.ObservedAt, f.e.CertificateExpires = now, now.Add(time.Hour)
	f.e.Generation.ResourceEnvelope = nil
	f.b.FromPlanSHA256, f.b.GenerationSHA256 = p.Digest, f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	f.a.IssuedAt, f.a.ExpiresAt = now, now.Add(30*time.Minute)
	f.e.Compat.Record.HelperStartWritesState = true
	pub, publisher, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
	initialUpgradeFixtureWithDeclaration(t, f, catalog, publisher, upgradeNodeSource(t, *p, f.e.NodeID), true)
	journal, _, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	issuer, _, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	s := upgradeCurrentSource{Initial: f.initial, Releases: catalog, NodeID: f.e.NodeID, Witness: journal,
		Fetch: func(context.Context, string, [32]byte) (upgradeCurrentReply, error) {
			t.Fatal("unexpected inventory read")
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}}
	w := upgradeIssuerWitness{Key: issuer, Fetch: func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error) {
		t.Fatal("unexpected issuer read")
		return upgradeIssuerHead{}, nil, ErrRecoveryRequired
	}}
	install := f.b.FromReceiptSHA256
	pins, err := s.initialPins(t.Context(), upgradeSnapshot{1, s.NodeID, hash(installIntentBytes(*p)), install, install})
	journalOK(t, err)
	target := upgradeReleasePin{f.b.ManifestSHA256, f.e.Manifest.Version, release.KeyID(pub)}
	archive := catalog[target.ManifestSHA256]
	_, _, digests, err := release.VerifyWithDigests(t.Context(), archive.Manifest, archive.Signature, archive.Archive, pub,
		release.Expectation{Version: target.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *f.e.SecurityFloor})
	journalOK(t, err)
	ack := upgradeAcknowledgements{NoAutomaticRollback: true}
	grant := f.sign(t)
	next, err := w.projectNext(t.Context(), s, target, string(grant), string(upgradeJSON(t, f.e)), ack, func() time.Time { return now })
	journalOK(t, err)
	var doc upgradeReviewProjection
	journalOK(t, decode([]byte(next.Review), &doc))
	prior := initialUpgradeIssuerHead(s.NodeID, install)
	row := upgradeJSON(t, upgradeIssuerEntry{1, prior.SHA256, strings.Repeat("c", 32), hash([]byte("request")), grant})
	head := upgradeIssuerHead{1, hash(row)}
	in := installedObservationInput{catalog: s, witness: w, prior: prior, rows: []string{string(row)},
		ca: []byte(admissionFixtureCA), enrolled: [32]byte{1}, protected: func(context.Context) error { return nil }}
	a := writerIntentApproval{
		intentOnly: true, source: upgradeReleasePin{f.initial.ManifestSHA256, f.initial.Version, release.KeyID(pub)},
		sourceAgent: p.Agent.SHA256, targetAgent: f.b.TargetAgentSHA256, signature: digests.SignatureSHA256,
		operator: upgradeProjectionApproval{target, ack, doc.Digest}, sealed: hash([]byte(next.Review)),
		journal: hash([]byte(next.Plan)), observation: hash([]byte(next.Observation)), trust: in.trustDigest(p.NodeCA.SHA256),
		prior: prior, head: head, forward: now.Add(time.Minute),
	}
	return a, writerIntentReview{in, pins, head, digests.SignatureSHA256, next, a.forward}, now
}

func TestWriterIntentApproval(t *testing.T) {
	approved, review, at := writerIntentFixture(t)
	for _, name := range []string{
		"exact", "unapproved", "different owner", "missing mode", "legacy", "source declaration", "source manifest",
		"source agent", "target agent", "target publisher", "target declaration", "missing document", "wrong document",
		"resealed change", "signature", "missing acknowledgement", "legacy journal", "issuer head", "issuer prefix",
		"enrollment", "data floor", "security floor", "before review", "expired grant", "certificate window", "forward expired",
		"shared issuer", "no live clock", "stripped review pin", "changed window", "missing loss signal",
		"short owner", "canceled", "missing protection", "lost", "missing consumption",
		"truncated inventory witness", "truncated issuer witness", "conflicting source", "legacy selector",
		"changed boot", "wrong candidate floor", "downgrade", "stopped", "missing operator digest",
	} {
		t.Run(name, func(t *testing.T) {
			a, r, now := approved, review, at
			r.input = review.input.cloneTrust()
			next := &r.proposal
			other := hash([]byte("different"))
			lost := make(chan struct{})
			var plan upgradeJournalPlan
			var e upgradePlanEvidence
			if !next.canonicalRecords(&plan, &e) {
				t.Fatal("bad fixture")
			}
			switch name {
			case "missing consumption":
				e.Consumed = nil
			case "truncated inventory witness":
				r.input.catalog.Witness = r.input.catalog.Witness[:31]
			case "truncated issuer witness":
				r.input.witness.Key = r.input.witness.Key[:31]
			case "conflicting source":
				r.input.catalog.modernSources = map[string]string{a.source.ManifestSHA256: other}
				a.trust = r.input.trustDigest(e.Installed.NodeCA.SHA256)
			case "legacy selector":
				r.input.catalog.rollbackSource = legacyNodeSource{manifest: a.source.ManifestSHA256, agent: a.sourceAgent}
				a.trust = r.input.trustDigest(e.Installed.NodeCA.SHA256)
			case "changed boot":
				e.Host.BootID = "7e7b5800-155b-4294-9dbe-ca105a7ea13b"
			case "wrong candidate floor":
				e.Compat.Record.NodeRollbackFloor = e.Manifest.Version
			case "downgrade":
				a.operator.Acknowledgements.Downgrade = true
			case "stopped":
				a.operator.Acknowledgements.Stopped = true
			case "missing operator digest":
				a.operator.DocumentSHA256 = strings.Repeat("0", 64)
			case "missing mode":
				a.intentOnly = false
			case "legacy":
				r.pins.sourceWithoutCompat = true
			case "source declaration":
				r.pins.sourceHelperStartWritesState = false
			case "source manifest":
				a.source.ManifestSHA256 = other
			case "source agent":
				a.sourceAgent = other
			case "target agent":
				a.targetAgent = other
			case "target publisher":
				a.operator.Release.PublisherID = other
			case "target declaration":
				e.Compat.Record.HelperStartWritesState = false
			case "missing document":
				next.Review = ""
			case "wrong document":
				a.operator.DocumentSHA256 = other
			case "resealed change":
				var doc upgradeReviewProjection
				journalOK(t, decode([]byte(next.Review), &doc))
				doc.Changes[0].ToSHA256 = other
				raw, err := doc.seal(doc.CreatedAt)
				journalOK(t, err)
				journalOK(t, decode([]byte(raw), &doc))
				next.Review, a.sealed, a.operator.DocumentSHA256 = raw, hash([]byte(raw)), doc.Digest
			case "signature":
				a.signature, r.signature = other, other
			case "missing acknowledgement":
				a.operator.Acknowledgements.NoAutomaticRollback = false
			case "legacy journal":
				plan.Binding.AcknowledgeNoAutomaticRollback = false
				next.Plan = string(upgradeJSON(t, plan))
				a.journal = hash([]byte(next.Plan))
			case "issuer head":
				r.head.SHA256, a.head.SHA256 = other, other
			case "issuer prefix":
				r.input.prior.SHA256, a.prior.SHA256 = other, other
				a.trust = r.input.trustDigest(e.Installed.NodeCA.SHA256)
			case "enrollment":
				r.input.enrolled[0]++
			case "data floor":
				e.DataFloor = e.Manifest.Version
			case "security floor":
				*e.SecurityFloor++
			case "before review":
				now = at.Add(-time.Second)
			case "expired grant":
				now = plan.Authorization.Payload.ExpiresAt
				a.forward, r.forward = now.Add(time.Second), now.Add(time.Second)
			case "shared issuer":
				r.input.witness.Key = r.input.catalog.Releases[a.source.ManifestSHA256].Key
				a.trust = r.input.trustDigest(e.Installed.NodeCA.SHA256)
			case "certificate window":
				e.CertificateExpires = a.forward.Add(30*time.Minute - time.Second)
			case "no live clock":
				next.Clock = nil
			case "stripped review pin":
				a.operator.DocumentSHA256 = ""
			case "changed window":
				r.forward = r.forward.Add(-time.Second)
			case "missing loss signal":
				lost = nil
			case "forward expired":
				now = a.forward
			case "missing protection":
				r.input.protected = nil
			case "lost":
				close(lost)
			}
			next.Observation = string(upgradeJSON(t, e))
			a.observation = hash([]byte(next.Observation))
			// Even a fresh commitment cannot repair inconsistent evidence.
			commitment := a.commitment()
			switch name {
			case "unapproved":
				commitment = writerIntentCommitment{}
			case "different owner":
				a.forward, r.forward = at.Add(45*time.Second), at.Add(45*time.Second)
			}
			until := a.forward.Add(upgradeCleanupGrace)
			if name == "short owner" {
				until = until.Add(-time.Nanosecond)
			}
			ctx, cancel := context.WithDeadline(t.Context(), until)
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			if got := commitment.matches(ctx, lost, now, a, r); got != (name == "exact") {
				t.Fatalf("intent comparison returned %v", got)
			}
		})
	}
	next := review.proposal
	if scope, err := installedLaunchScope(approved.journal, next.Plan, next.Observation, approved.forward); err != ErrRecoveryRequired || scope != (upgradeLaunchScope{}) {
		t.Fatal("intent comparison enabled installed launch")
	}
}

func TestWriterIntentProjectionHistoryPins(t *testing.T) {
	a, review, now := writerIntentFixture(t)
	owner, cancel := context.WithDeadline(t.Context(), a.forward.Add(upgradeCleanupGrace))
	defer cancel()
	lost := make(chan struct{})
	commitment := a.commitment()
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	var doc upgradeReviewProjection
	if !review.proposal.canonicalRecords(&plan, &e) || !canonicalUpgradeRecord(review.proposal.Review, &doc) ||
		!commitment.matches(owner, lost, now, a, review) {
		t.Fatal("expected an exact writer review")
	}
	target, to, ok := review.pins.target(e, review.input.catalog.Initial)
	want := upgradeFileChange{configRoot + "/preflight.json", review.pins.installedPreflightSHA256, to, "preflight"}
	if !ok || target.Digest != doc.Target.Digest || len(doc.Changes) == 0 || doc.Changes[len(doc.Changes)-1] != want {
		t.Fatal("projection differs from history target or preflight")
	}
	// The same signed proposal must be rechecked against this guard's pins.
	for _, name := range []string{"source absent", "target retained", "preflight changed"} {
		t.Run(name, func(t *testing.T) {
			r := review
			switch name {
			case "source absent":
				r.pins.retainedAgents = nil
			case "target retained":
				r.pins.retainedAgents = []string{a.sourceAgent, a.targetAgent}
			case "preflight changed":
				r.pins.installedPreflightSHA256 = to
			}
			if _, _, ok := r.pins.target(e, r.input.catalog.Initial); ok || commitment.matches(owner, lost, now, a, r) {
				t.Fatal("changed history accepted")
			}
		})
	}
}
