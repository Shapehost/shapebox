//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
)

// INS01VMReceipt contains the approved request, original genesis pin and
// node-verified response. Only Read can supply the candidate SQL row.
type INS01VMReceipt struct {
	Actor, KeySHA256 string
	Proposal         machines.UpgradeAuthorizationInput
	Prior            machines.UpgradeIssuerHead
	Reply            string
	Read             func(context.Context) ([]string, error)
	OwnerReview      context.Context // Optional test lifetime, independent of the observation.
	ReserveIntent    bool            // Separate one-use test permission to occupy the owner slot.
	BindSource       bool            // Also compare the installed fleet holder before release.
	CompareJournal   bool            // Also compare a second decision against the occupied slot. No write.
	SpendJournal     bool            // Separately approved one-use claim.
	RetainIntent     bool            // Disposable writer only. Stop after intent unless separately approved below.
	StageTarget      bool            // Separate one-use approval, ending before admission closure.
	owner            *ins01OwnerFixture
}

// The guest operator prepares a separate, empty directory before the
// test. Hold its original pin from before the receipt and proposal reads.
type ins01OwnerFixture struct {
	root      *os.File
	pin       upgradeOwnerPin
	relock    func(func() string) string
	challenge func(context.Context, byte, [32]byte) bool
}

// CheckINS01VMReceipt checks correspondence on the single-owner guest.
// This is a separate observation after the sole grant and its retry.
// It cannot issue, consume, advance a checkpoint or rule out a later void.
func CheckINS01VMReceipt(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, e INS01VMReceipt) string {
	q := e.Proposal
	if upgradeReviewExpired(ctx) || e.Read == nil || !upgradeID.MatchString(e.Actor) || !validHash(e.KeySHA256) ||
		e.KeySHA256 == hash(nil) || len(e.Reply) == 0 || len(e.Reply) > maxJSON || !p.AutomaticQualification || p.Config.ResourceEnvelope ||
		!upgradeID.MatchString(q.PolicyID) || q.InstallSHA256 != completion || q.NodeID != enrolled.Node ||
		q.GenerationSHA256 != enrolled.Generation || q.ValiditySeconds != 600 {
		return "echo-input"
	}
	if INS01EligiblePair && e.OwnerReview != nil {
		// The separate eligible pair has no authority for a writer slot.
		return "owner-mode"
	}
	if e.ReserveIntent && e.OwnerReview == nil || e.BindSource && !e.ReserveIntent || e.CompareJournal && !e.BindSource || e.SpendJournal && !e.CompareJournal ||
		e.RetainIntent && (!e.SpendJournal || !INS01WriterEnabled) ||
		e.StageTarget && (!e.RetainIntent || !INS01StageEnabled) || reviewedINS01Retention(ctx) != nil {
		return "owner-mode"
	}
	if stop := reviewedINS01Stop(ctx); stop != nil {
		if !stop.matches(ctx, e) {
			return "owner-mode"
		}
		e.Read = stop.originalRead
	}
	if e.OwnerReview != nil {
		const root = "/root/ins01vm/owner-review"
		if enrolled.CycleApproval == "" || upgradeReviewExpired(e.OwnerReview) || rootPath(root, true) != nil {
			return "owner-mode"
		}
		dir, err := os.Open(root)
		if err != nil {
			return "owner-root"
		}
		defer dir.Close()
		pin, err := pinUpgradeOwner(dir)
		if err != nil {
			return "owner-pin"
		}
		e.owner = &ins01OwnerFixture{root: dir, pin: pin}
	}
	if e.RetainIntent {
		var trial ins01Retention
		if e.StageTarget {
			trial = newINS01StageRetention()
		} else {
			trial = newINS01Retention()
		}
		if trial == nil {
			return "writer-disabled"
		}
		ctx = context.WithValue(ctx, ins01RetentionKey{}, trial)
	}
	ctx, lose := context.WithTimeout(ctx, 25*time.Second)
	defer lose()
	return withINS01VMInstallation(ctx, p, path, pair, completion, enrolled, func(ctx context.Context, first ins01VMFirst, initial upgradeInitialInstall, archive upgradeReleaseArchive) string {
		pin, r := first.pin, first.review
		prior := machines.UpgradeIssuerHead{InstallSHA256: completion, HeadSHA256: pin.Head.SHA256,
			PublicKey: pin.ExecutionPublicKey, KeyID: executiongrant.KeyIDFor(pin.ExecutionPublicKey)}
		if prior != e.Prior || r.CPRelease != ins01R2 || r.CPSchemaVersion != 118 || r.MinSecurityEpoch != 0 ||
			q.ManifestSHA256 != r.R2.Manifest || r.R1.Agent == r.R2.Agent || r.R1.Source == r.R2.Source {
			return "echo-prior"
		}
		return first.echoLocked(ctx, lose, initial, archive, e)
	})
}

func (first ins01VMFirst) echoLocked(ctx context.Context, lose context.CancelFunc, initial upgradeInitialInstall, archive upgradeReleaseArchive, e INS01VMReceipt) (why string) {
	p, state := first.plan, first.in.state
	done, err := DecodeInstallCompletion(p, []byte(initial.Completion))
	if err != nil {
		return "echo-install"
	}
	data, err := lockData(p.Snapshot.DataDir)
	if err != nil {
		return "echo-lock"
	}
	defer func() {
		if data != nil && data.Close() != nil {
			why = "echo-close"
		}
	}()
	stop, reason := ins01WatchGrant(state.agent.Name(), [2]int{first.live.node.MainPID, first.live.helper.MainPID}, lose)
	if reason != "" {
		return "echo-watch"
	}
	transition := reviewedINS01Stop(ctx)
	if transition != nil {
		stop = transition.echo(ctx, first, stop)
		if stop == nil {
			return "echo-watch"
		}
	}
	defer func() {
		loss := stop()
		if loss != "" || upgradeReviewExpired(ctx) {
			// A staged receipt always has an outer cycle watch. Leave
			// its failure detail intact for the bounded outcome there.
			if trial := reviewedINS01Retention(ctx); loss != "" || trial == nil || !trial.staged() || why == "" {
				why = "echo-loss"
			}
		}
	}()
	root, err := lockedUpgradeDataStamp(data)
	agent, mount, ok := upgradeAgentLockParent(state.agent)
	identity, statErr := upgradeIdentityStamp(state.agent)
	if err != nil || root.Dev != p.Snapshot.DataDevice || root.Ino != p.Snapshot.DataInode || statErr != nil ||
		!ok || agent.Dev != done.State.Device || agent.Ino != done.State.Inode {
		return "echo-root"
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || len(before.attempts) != 0 || requireNoUpgradeJournal(data) != nil {
		return "echo-journal"
	}
	stable := func(finished bool) bool {
		start := time.Now().Round(0)
		var o upgradeGenesisObservation
		var err error
		if finished && transition != nil {
			o, err = transition.snapshot(ctx)
		} else {
			o, err = runningGenesis(ctx, p)
		}
		if err != nil || !o.Helper.Valid() || !o.Helper.RestrictedNetwork || o.Helper.Generation.ResourceEnvelope != nil ||
			o.Helper.SHA256 != first.enrolled.Generation || o.RuntimeTrustSHA256 != hash([]byte(initial.RuntimeTrust)) ||
			o.Host.ObservedAt.Before(start) || o.Host.ObservedAt.After(time.Now()) ||
			checkUpgradeHost(p, o.Host, o.Helper.Generation, first.expiry, o.Host.ObservedAt) != nil ||
			first.in.protected(ctx) != nil || !state.intactInstallation(p, o.Host, false) {
			return false
		}
		after, scanErr := scanUpgradeJournal(data, nil)
		id, statErr := upgradeIdentityStamp(state.agent)
		dir, liveMount, intact := upgradeAgentLockParent(state.agent)
		end, lockErr := lockedUpgradeDataStamp(data)
		same := reflect.DeepEqual(before, after) && end == root && requireNoUpgradeJournal(data) == nil
		if finished && e.RetainIntent {
			r := reviewedINS01Retention(ctx)
			same = r != nil && r.changed(root, before) && r.final(data) == nil
		}
		return scanErr == nil && same && statErr == nil && id == identity &&
			intact && dir == agent && liveMount == mount && lockErr == nil && rootPath(data.Name(), true) == nil &&
			first.expiry.After(time.Now().Add(30*time.Minute)) && !upgradeReviewExpired(ctx)
	}
	if !stable(false) {
		return "echo-observation"
	}
	// The owner must acquire its lock before DATA. End the receipt's
	// DATA interval once, under continuous worker exclusion, PID watches
	// and directory monitoring. Compare the original stamps on reentry.
	handedOff := false
	if e.owner != nil {
		e.owner.relock = func(compare func() string) string {
			if handedOff || compare == nil || !stable(false) {
				return "owner-handoff"
			}
			handedOff = true
			held := data
			data = nil
			if held.Close() != nil || upgradeReviewExpired(ctx) {
				return "owner-close"
			}
			if step := compare(); step != "" {
				return step
			}
			var err error
			data, err = lockData(p.Snapshot.DataDir)
			if err != nil {
				return "owner-reacquire"
			}
			return ""
		}
	}
	if step := first.compareEcho(ctx, lose, data, initial, archive, e); step != "" {
		return step
	}
	if handedOff != (e.owner != nil) || !stable(true) {
		return "echo-changed"
	}
	return ""
}

// The witnesses sign only the initial installation and the first head
// reconstructed from the approval, genesis and verified response. Neither
// accepts a head selected by the database or by a negative case below.
func (first ins01VMFirst) compareEcho(ctx context.Context, lose context.CancelFunc, data *os.File, initial upgradeInitialInstall, archive upgradeReleaseArchive, e INS01VMReceipt) string {
	pin, q := first.pin, e.Proposal
	grant, err := verifyUpgradeAuthorization([]byte(e.Reply), []byte(initial.RuntimeTrust), pin.NodeID, time.Now())
	if err != nil || grant.KeyID != e.Prior.KeyID || grant.Class != "ii" || grant.CPRelease != ins01R2 ||
		grant.PreviousRelease != ins01R1 || grant.CPSchemaVersion != 118 || grant.StoppedMachines != 0 ||
		grant.GenerationSHA256 != q.GenerationSHA256 || grant.ManifestSHA256 != q.ManifestSHA256 ||
		grant.PolicyID != q.PolicyID || grant.ExpiresAt.Sub(grant.IssuedAt) != time.Duration(q.ValiditySeconds)*time.Second {
		return "echo-grant"
	}
	prior := upgradeIssuerStatement{pin.NodeID, pin.InstallReceiptSHA256, hash([]byte(initial.RuntimeTrust)), 0, pin.Head.SHA256}
	entry := upgradeIssuerEntry{1, prior.Head, e.Actor, e.KeySHA256, json.RawMessage(e.Reply)}
	expected, err := json.Marshal(entry)
	if err != nil {
		return "echo-entry"
	}
	current := prior
	current.Count, current.Head = 1, hash(expected)
	statement, err := json.Marshal(current)
	if err != nil {
		return "echo-statement"
	}
	read := func(step context.Context) string {
		rows, err := e.Read(step)
		if err != nil || len(rows) != 1 || rows[0] != string(expected) || upgradeReviewExpired(step) {
			return ""
		}
		return rows[0]
	}
	row := read(ctx)
	if row == "" {
		return "echo-sql"
	}
	inventory, journalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "echo-inventory"
	}
	defer clear(journalKey)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "echo-issuer"
	}
	defer clear(issuerKey)
	snap := upgradeSnapshot{1, pin.NodeID, hash(installIntentBytes(first.plan)), prior.Installation, prior.Installation}
	body, err := json.Marshal(snap)
	if err != nil {
		return "echo-snapshot"
	}
	sig := ed25519.Sign(journalKey, append([]byte(upgradeSnapshotDomain), body...))
	envelope, err := json.Marshal(signedUpgradeSnapshot{snap, base64.RawURLEncoding.EncodeToString(sig)})
	if err != nil {
		return "echo-envelope"
	}
	// A mismatched expectation fails after both refreshes. A changed
	// canonical row fails history verification before the issuer refresh.
	const receiptOrder = "ijji" + "ijj" + "ijji"
	order := receiptOrder + ins01ProposalOrder
	if e.owner != nil {
		order += "oijjic"
		if e.StageTarget {
			// A second independent challenge surrounds the historical
			// issuer and inventory refresh, sharing the same nonce set.
			order += "pijjiq"
		} else if e.RetainIntent {
			order += "ijji"
		}
	}
	seen := map[[32]byte]bool{}
	check := func(step context.Context, role byte, node string, nonce [32]byte) bool {
		if upgradeReviewExpired(step) || node != pin.NodeID || len(seen) >= len(order) ||
			order[len(seen)] != role || nonce == ([32]byte{}) || seen[nonce] {
			return false
		}
		seen[nonce] = true
		return true
	}
	if e.owner != nil {
		e.owner.challenge = func(step context.Context, role byte, nonce [32]byte) bool {
			return check(step, role, pin.NodeID, nonce)
		}
	}
	s := upgradeCurrentSource{Initial: initial, NodeID: pin.NodeID, Witness: inventory,
		Releases: map[string]upgradeReleaseArchive{initial.ManifestSHA256: archive},
		Fetch: func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
			if !check(step, 'j', node, nonce) {
				lose()
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			r := upgradeCurrentReply{Envelope: string(envelope), Proofs: []string{}}
			r.Signature = ed25519.Sign(journalKey, upgradeCurrentMessage(nonce, "", r.digest()))
			return r, nil
		}}
	w := upgradeIssuerWitness{Key: issuer, Fetch: func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		if install != prior.Installation || !check(step, 'i', node, nonce) || read(step) != row {
			lose()
			return upgradeIssuerHead{}, nil, ErrRecoveryRequired
		}
		msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
		return upgradeIssuerHead{1, current.Head}, ed25519.Sign(issuerKey, append(msg, statement...)), nil
	}}
	want := upgradeAuthorizationExpectation{
		adminID: e.Actor, requestKeySHA256: e.KeySHA256, class: "ii", nodeID: q.NodeID, installSHA256: q.InstallSHA256,
		generationSHA256: q.GenerationSHA256, manifestSHA256: q.ManifestSHA256, policyID: q.PolicyID, validitySeconds: q.ValiditySeconds,
	}
	compare := func(candidate string, slot upgradeAuthorizationExpectation) error {
		return w.compareAuthorizationReceiptLocked(ctx, data, s, prior, []string{candidate}, slot, e.Reply, time.Now)
	}
	changed := want
	changed.requestKeySHA256 = hash([]byte(e.KeySHA256))
	if changed == want || compare(row, changed) != ErrRecoveryRequired || len(seen) != 4 {
		return "echo-key"
	}
	entry.RequestKeySHA256 = changed.requestKeySHA256
	altered, err := json.Marshal(entry)
	if err != nil || compare(string(altered), changed) != ErrRecoveryRequired || len(seen) != 7 {
		return "echo-fork"
	}
	if compare(row, want) != nil || len(seen) != len(receiptOrder) {
		return "echo-receipt"
	}
	if step := first.compareProposal(ctx, data, s, w, row, e); step != "" {
		return step
	}
	if len(seen) != len(order) || read(ctx) != row || !time.Now().Before(grant.ExpiresAt) {
		return "echo-final"
	}
	return ""
}
