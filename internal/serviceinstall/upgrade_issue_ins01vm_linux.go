//go:build linux && integration && ins01vm

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// These controls are only for a disposable VM with a single test operator.
// The control-plane side owns the session and its throwaway execution signer.
// The installation side receives neither. It never writes an upgrade record.
type INS01VMGrant struct {
	Actor, KeySHA256 string
	Proposal         machines.UpgradeAuthorizationInput
	CancelAtAudit    bool
	Submit           func(machines.UpgradeAuthorizationReview, context.CancelFunc) ([]byte, error)
}

// verifyBoth authenticates two disjoint signed archives inside one live
// observation. Every new observation verifies both again from disk.
func (r ins01PairReview) verifyBoth(ctx context.Context, key ed25519.PublicKey, p Plan) (ins01VerifiedRelease, ins01VerifiedRelease, error) {
	if len(key) != ed25519.PublicKeySize {
		return ins01VerifiedRelease{}, ins01VerifiedRelease{}, ErrRecoveryRequired
	}
	verify := func(version string, pins ins01ReleasePins) func(context.Context) (ins01VerifiedRelease, error) {
		pub := bytes.Clone(key)
		return func(step context.Context) (ins01VerifiedRelease, error) {
			x, ok := r.verify(step, pub, version, pins)
			if !ok ||
				(version == ins01R1 && x.agent.Size != installedUpgradeAgentSize(p)) {
				return ins01VerifiedRelease{}, ErrRecoveryRequired
			}
			return x, nil
		}
	}
	return pairedUpgradeReads(ctx, verify(ins01R1, r.R1), verify(ins01R2, r.R2))
}

// CheckINS01VMGrant lends a new installed verifier for one local transaction.
// The only successful return values are a confirmed cancellation with no
// grant and a fully verified, forward-only proposal. Neither starts a writer.
func CheckINS01VMGrant(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, test INS01VMGrant) string {
	q := test.Proposal
	if !upgradeID.MatchString(test.Actor) || !validHash(test.KeySHA256) || test.Submit == nil || !p.AutomaticQualification || p.Config.ResourceEnvelope ||
		!upgradeID.MatchString(q.PolicyID) || q.NodeID != enrolled.Node || q.GenerationSHA256 != enrolled.Generation ||
		q.InstallSHA256 != completion || q.ValiditySeconds != 600 {
		return "issue-input"
	}
	return withINS01VMGenesis(ctx, p, path, pair, completion, enrolled, func(ctx, observer context.Context, lose context.CancelFunc, first ins01VMFirst, verify func(context.Context) (upgradegrant.GenesisLease, error)) string {
		r, in, pin := first.review, first.in, first.pin
		if r.CPRelease != ins01R2 || r.CPSchemaVersion != 118 || r.MinSecurityEpoch != 0 ||
			q.ManifestSHA256 != r.R2.Manifest || r.R1.Agent == r.R2.Agent || r.R1.Source == r.R2.Source {
			return "issue-pair"
		}
		source := in.catalog.Releases[r.R1.Manifest]
		old, candidate, err := r.verifyBoth(observer, source.Key, p)
		if err != nil {
			return "issue-releases"
		}
		key, err := base64.RawURLEncoding.DecodeString(pin.ExecutionPublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return "issue-key"
		}
		base := ins01PairDir + "/" + ins01PairBase(ins01R2)
		a := upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: source.Key}
		dir, err := os.Open("/opt")
		if err != nil {
			return "issue-path"
		}
		defer dir.Close()
		before, err := upgradeDestination(observer, dir, p, r.R2.Agent, true)
		if err != nil || !rollbackRootMatches(dir, "/opt") {
			return "issue-destination"
		}
		live, err := runningGenesis(observer, p)
		if err != nil || !live.Helper.Valid() || !live.Helper.RestrictedNetwork || live.Helper.Generation.ResourceEnvelope != nil || live.Helper.SHA256 != enrolled.Generation ||
			live.RuntimeTrustSHA256 != hash([]byte(in.catalog.Initial.RuntimeTrust)) || in.protected(observer) != nil {
			return "issue-observation"
		}
		review := machines.UpgradeAuthorizationReview{
			Actor: test.Actor, KeySHA256: test.KeySHA256, Proposal: q, Observer: observer, Source: live.Helper.Generation, VerifyGenesis: verify,
			Head: machines.UpgradeIssuerHead{InstallSHA256: completion, HeadSHA256: pin.Head.SHA256, PublicKey: pin.ExecutionPublicKey, KeyID: executiongrant.KeyIDFor(pin.ExecutionPublicKey)},
			Pins: machines.UpgradeAuthorizationPins{
				Version: ins01R2, ManifestSHA256: r.R2.Manifest, Publisher: bytes.Clone(a.Key), OtherKeys: []ed25519.PublicKey{key, bytes.Clone(in.witness.Key), bytes.Clone(in.catalog.Witness)},
				SecurityFloor: &r.MinSecurityEpoch, CPRelease: ins01R2, PreviousRelease: ins01R1, CPSchemaVersion: r.CPSchemaVersion,
			},
			Manifest: a.Manifest, Signature: a.Signature, Archive: a.Archive,
		}
		raw, reason := first.monitorGrant(observer, lose, review, test)
		if reason != "" {
			return reason
		}
		after, err := upgradeDestination(ctx, dir, p, r.R2.Agent, true)
		if err != nil || before != after || !rollbackRootMatches(dir, "/opt") {
			return "issue-destination-changed"
		}
		if test.CancelAtAudit {
			if len(raw) != 0 || observer.Err() != context.Canceled {
				return "issue-not-canceled"
			}
			return ""
		}
		if upgradeReviewExpired(observer) || len(raw) == 0 || len(raw) > maxJSON {
			return "issue-empty"
		}
		e := upgradePlanEvidence{
			Manifest: candidate.manifest, Compat: candidate.compat, Installed: p, Host: live.Host, Generation: live.Helper.Generation,
			NodeID: pin.NodeID, RuntimeTrust: []byte(in.catalog.Initial.RuntimeTrust), CertificateExpires: first.expiry,
			HeadReceiptSHA256: completion, InstalledRelease: ins01R1, DataFloor: old.compat.Record.NodeRollbackFloor,
			SecurityFloor: &r.MinSecurityEpoch, Consumed: upgradeConsumption{},
		}
		return first.checkGrant(observer, q, e, candidate, a, raw)
	})
}

// Bind the original process identities and directory before checking
// the pinned ownership a second time. Stop joins the watcher and checks
// readiness again so a queued event at the handoff cannot be missed.
func ins01WatchGrant(agent string, pids [2]int, lose context.CancelFunc) (func() string, string) {
	var fds [3]unix.PollFd
	n := 0
	cleanup := func() {
		for _, f := range fds[:n] {
			unix.Close(int(f.Fd))
		}
	}
	add := func(fd int) { fds[n] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}; n++ }
	for _, pid := range pids {
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			cleanup()
			return nil, "issue-pid"
		}
		add(fd)
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		cleanup()
		return nil, "issue-tracker"
	}
	add(fd)
	if _, err := unix.InotifyAddWatch(fd, agent, unix.IN_ATTRIB|unix.IN_CREATE|unix.IN_MODIFY|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF|unix.IN_DONT_FOLLOW|unix.IN_ONLYDIR); err != nil {
		cleanup()
		return nil, "issue-watch"
	}
	poll := func(timeout int) string {
		for {
			n, err := unix.Poll(fds[:], timeout)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return "issue-poll"
			}
			if n == 0 {
				return ""
			}
			if fds[0].Revents != 0 {
				return "issue-node-exit"
			}
			if fds[1].Revents != 0 {
				return "issue-helper-exit"
			}
			return "issue-agent-event"
		}
	}
	stop := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		defer cleanup()
		for {
			reason := poll(10)
			if reason == "" {
				select {
				case <-stop:
					reason = poll(0)
				default:
					continue
				}
			}
			if reason != "" {
				lose()
			}
			done <- reason
			return
		}
	}()
	return func() string { close(stop); return <-done }, ""
}

// Watch the live processes and the agent directory during SQL. The VM has
// no competing operator. Even a normal heartbeat invalidates this sample.
// No agent key, certificate file or identity contents are opened here.
func (first ins01VMFirst) monitorGrant(ctx context.Context, lose context.CancelFunc, r machines.UpgradeAuthorizationReview, test INS01VMGrant) ([]byte, string) {
	state := first.in.state
	stop, why := ins01WatchGrant(state.agent.Name(), [2]int{first.live.node.MainPID, first.live.helper.MainPID}, lose)
	if why != "" {
		return nil, why
	}
	before, err := upgradeIdentityStamp(state.agent)
	if err != nil || first.in.protected(ctx) != nil {
		stop()
		return nil, "issue-prior"
	}
	var raw []byte
	var issueErr error
	func() {
		defer func() { why = stop() }()
		raw, issueErr = test.Submit(r, lose)
	}()
	if why != "" {
		return nil, why
	}
	now, err := upgradeIdentityStamp(state.agent)
	if err != nil || now != before {
		return nil, "issue-changed"
	}
	if probeINS01VMData(first.in) != nil {
		return nil, "issue-locked"
	}
	if issueErr != nil {
		return nil, "issue-submit"
	}
	return raw, ""
}

func ins01ExpectedAcknowledgements(got []string) bool {
	if INS01EligiblePair {
		return got != nil && len(got) == 0
	}
	return len(got) == 1 && got[0] == "no_automatic_rollback"
}

func (first ins01VMFirst) checkGrant(ctx context.Context, q machines.UpgradeAuthorizationInput, e upgradePlanEvidence, candidate ins01VerifiedRelease, archive upgradeReleaseArchive, raw []byte) string {
	granted, err := verifyUpgradeAuthorization(raw, e.RuntimeTrust, q.NodeID, time.Now())
	if err != nil || granted.KeyID != executiongrant.KeyIDFor(first.pin.ExecutionPublicKey) || granted.PolicyID != q.PolicyID ||
		granted.CPRelease != ins01R2 || granted.PreviousRelease != ins01R1 || granted.CPSchemaVersion != 118 ||
		granted.ManifestSHA256 != q.ManifestSHA256 || granted.GenerationSHA256 != q.GenerationSHA256 ||
		granted.StoppedMachines != 0 || granted.ExpiresAt.Sub(granted.IssuedAt) != time.Duration(q.ValiditySeconds)*time.Second {
		return "issue-grant"
	}
	b := upgradePlanBinding{AuthorizationSHA256: hash(raw), ManifestSHA256: q.ManifestSHA256,
		FromPlanSHA256: first.plan.Digest, FromReceiptSHA256: q.InstallSHA256,
		GenerationSHA256: q.GenerationSHA256, TargetAgentSHA256: candidate.agent.SHA256,
		TargetAgentSize: candidate.agent.Size, AcknowledgeNoAutomaticRollback: !INS01EligiblePair}
	if validateUpgradePlanAuthority(b, raw, e, time.Now()) != nil {
		return "issue-authority"
	}
	var env upgradeAuthorization
	if !canonicalUpgradeRecord(string(raw), &env) {
		return "issue-envelope"
	}
	env.Payload.ID = strings.Repeat("0", 32)
	if env.Payload.ID == granted.ID {
		env.Payload.ID = strings.Repeat("1", 32)
	}
	bad, err := json.Marshal(env)
	if err != nil {
		return "issue-negative"
	}
	changed := b
	changed.AuthorizationSHA256 = hash(bad)
	if validateUpgradePlanAuthority(changed, bad, e, time.Now()) == nil {
		return "issue-altered-grant"
	}
	changed = b
	changed.ManifestSHA256 = first.review.R1.Manifest
	if validateUpgradePlanAuthority(changed, raw, e, time.Now()) == nil {
		return "issue-altered-manifest"
	}
	observation, err := json.Marshal(e)
	if err != nil {
		return "issue-marshal"
	}
	catalog := first.in.catalog
	catalog.Releases[q.ManifestSHA256] = archive
	pin := upgradeReleasePin{q.ManifestSHA256, ins01R2, first.review.Publisher}
	project := func(ack bool) (upgradeProposal, error) {
		return first.in.witness.projectNext(ctx, catalog, pin, string(raw), string(observation), upgradeAcknowledgements{NoAutomaticRollback: ack}, time.Now)
	}
	if got, err := project(INS01EligiblePair); err != ErrRecoveryRequired || got.Plan != "" || got.Review != "" {
		return "issue-wrong-ack"
	}
	next, err := project(!INS01EligiblePair)
	var plan upgradeJournalPlan
	var doc upgradeReviewProjection
	if err != nil || !canonicalUpgradeRecord(next.Plan, &plan) || plan.Binding != b || decode([]byte(next.Review), &doc) != nil ||
		!ins01ExpectedAcknowledgements(doc.Acknowledgements) {
		return "issue-projection"
	}
	outcome, err := rollbackDisposition(upgradeHistoricalProof{upgradePlanEvidence: e}, 7)
	if err != nil || outcome != ins01ExpectedDisposition() || upgradeReviewExpired(ctx) {
		return "issue-rollback"
	}
	return ""
}
