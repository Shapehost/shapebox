//go:build linux && integration && ins01vm

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// CheckINS01VMGenesis exercises the installed first-grant lease in a
// disposable, single-owner VM. Two in-memory witness fixtures answer only
// for the preselected initial installation and empty issuance history.
// The lease stays here and is canceled without issuing a grant.
func CheckINS01VMGenesis(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment) string {
	return withINS01VMGenesis(ctx, p, path, pair, completion, enrolled, nil)
}

// The standalone cancellation test and the disposable issuer each need
// their own observation, keys, challenges and single-use verifier.
type ins01VMFirst struct {
	plan     Plan
	review   ins01PairReview
	live     runningUpgradeUnits
	in       installedObservationInput
	pin      upgradeGenesisPin
	enrolled INS01VMEnrollment
	expiry   time.Time
	// Borrowed only inside the approved cycle callback.
	worker *os.File
}

type ins01VMCheck func(context.Context, ins01VMFirst, upgradeInitialInstall, upgradeReleaseArchive) string

type ins01VMConsumer func(context.Context, context.Context, context.CancelFunc, ins01VMFirst, func(context.Context) (upgradegrant.GenesisLease, error)) string

func withINS01VMGenesis(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, use ins01VMConsumer) string {
	return withINS01VMInstallation(ctx, p, path, pair, completion, enrolled, func(ctx context.Context, first ins01VMFirst, initial upgradeInitialInstall, archive upgradeReleaseArchive) string {
		if use == nil {
			if why := first.proveCycle(ctx); why != "" {
				return why
			}
		}
		return first.exercise(ctx, initial, archive, use)
	})
}

// Share the pinned installation, enrollment and process checks. Each
// observation supplies its own witnesses and has no access to earlier keys.
func withINS01VMInstallation(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, check ins01VMCheck) string {
	plan, err := PlanFileBytes(p)
	if err != nil || upgradeReviewExpired(ctx) || ValidatePlan(p) != nil || os.Geteuid() != 0 ||
		p.Snapshot.Architecture != "amd64" || p.Forwarding != nil || p.RuntimeTrust == nil ||
		!validHash(completion) || !validHash(pair) || !validHash(enrolled.Generation) ||
		!upgradeID.MatchString(enrolled.Node) || rootPath(p.Snapshot.DataDir, true) != nil {
		return "genesis-input"
	}
	inputs, err := readINS01PairInputs(p, path)
	if err != nil || inputs[path].body != string(plan) {
		return "genesis-files"
	}
	raw := inputs[ins01PairDir+"/review.json"].body
	var review ins01PairReview
	if hash([]byte(raw)) != pair || !strings.HasSuffix(raw, "\n") ||
		!canonicalUpgradeRecord(strings.TrimSuffix(raw, "\n"), &review) || review.PreviousRelease != ins01R1 ||
		review.R1.Agent != p.Agent.SHA256 || !validHash(review.R1.Manifest) {
		return "genesis-review"
	}
	pub, err := release.ReadTrustedKey(ins01PairDir + "/publisher.pem")
	if err != nil || release.KeyID(pub) != review.Publisher {
		return "genesis-publisher"
	}
	receipt, err := readPinned(Pin{p.Snapshot.DataDir + "/service-install/complete.json", completion}, maxJSON)
	if err != nil {
		return "genesis-receipt"
	}
	node, err := readPinned(p.NodeConfig, maxJSON)
	if err != nil {
		return "genesis-node"
	}
	defer clear(node)
	ca, err := readPinned(Pin{configRoot + "/node-ca.pem", p.NodeCA.SHA256}, nodepki.MaxPEMBytes)
	if err != nil {
		return "genesis-ca"
	}
	expiry, err := genesisCertificateExpiry(enrolled.Node, enrolled.Fingerprint, ca, enrolled.LeafDER)
	if err != nil {
		return "genesis-enrollment"
	}
	trust, err := readPinned(Pin{configRoot + "/runtime-trust.json", p.RuntimeTrust.SHA256}, maxJSON)
	var keys runtimeTrustDocument
	if err != nil || validateRuntimeTrust(trust) != nil || decode(trust, &keys) != nil || keys.NodeID != enrolled.Node {
		return "genesis-trust"
	}
	initial := upgradeInitialInstall{
		Plan: string(plan), Completion: string(receipt), RuntimeTrust: string(trust),
		NodeConfig: string(node), HelperPreflight: inputs[p.HelperPreflight.Path].body,
		Version: ins01R1, ManifestSHA256: review.R1.Manifest,
	}
	base := ins01PairDir + "/" + ins01PairBase(ins01R1)
	archive := upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: pub}
	pin := upgradeGenesisPin{enrolled.Node, completion, keys.PublicKey, initialUpgradeIssuerHead(enrolled.Node, completion)}
	data, err := os.Open(p.Snapshot.DataDir)
	if err != nil {
		return "genesis-data"
	}
	defer data.Close()
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	state, err := files.open(data, "service-agent", true)
	if err != nil {
		return "genesis-agent"
	}
	defer state.Close()
	in := installedObservationInput{state: restoredObserverState{data, state}, enrolled: enrolled.Fingerprint,
		ca: ca, rows: []string{}, prior: pin.Head}
	live, err := observeRunningUpgrade(ctx, p, p.Agent.SHA256)
	if err != nil {
		return "genesis-services"
	}
	// The fixture excludes other operators. Check identity at each guard
	// and keep both original processes pinned through lease release.
	in.protected = func(step context.Context) error {
		now, err := observeRunningUpgrade(step, p, p.Agent.SHA256)
		if err != nil || now != live || requireCurrentUnits(step, p, showUpgradeReload) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	// The final comparison belongs to the same worker exclusion as the
	// observation. A healthy worker can replace a retention file as soon
	// as the lock is released, changing the service-agent directory stamp.
	if stop := reviewedINS01Stop(ctx); stop != nil {
		first := ins01VMFirst{plan: p, review: review, live: live, in: in, pin: pin, enrolled: enrolled, expiry: expiry}
		return stop.installation(ctx, first, initial, archive, check, func() bool {
			final, err := readINS01PairInputs(p, path)
			return err == nil && reflect.DeepEqual(inputs, final)
		})
	}
	var confirmed runningUpgradeUnits
	finish := func(step context.Context, first ins01VMFirst, initial upgradeInitialInstall, archive upgradeReleaseArchive) string {
		if why := check(step, first, initial, archive); why != "" {
			return why
		}
		now, err := observeRunningUpgrade(step, p, p.Agent.SHA256)
		if err != nil || now != live || !in.state.intactInstallation(p, p.Snapshot, false) || checkINS01Ending(step, data) != nil {
			return "genesis-continuity"
		}
		final, err := readINS01PairInputs(p, path)
		if err != nil || !reflect.DeepEqual(inputs, final) || upgradeReviewExpired(step) {
			return "genesis-final"
		}
		confirmed = now
		return ""
	}
	var step string
	after, err := withRunningProcesses(ctx, live.node.MainPID, live.helper.MainPID, func() (runningUpgradeUnits, error) {
		first := ins01VMFirst{plan: p, review: review, live: live, in: in, pin: pin, enrolled: enrolled, expiry: expiry}
		step = first.inspectCycle(ctx, initial, archive, finish)
		if step != "" {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return confirmed, nil
	})
	if step != "" {
		return step
	}
	if err != nil || after != live || upgradeReviewExpired(ctx) {
		return "genesis-continuity"
	}
	return ""
}

func (first ins01VMFirst) exercise(ctx context.Context, initial upgradeInitialInstall, archive upgradeReleaseArchive, use ins01VMConsumer) string {
	in, p, pin, enrolled, expiry := first.in, first.plan, first.pin, first.enrolled, first.expiry
	inventory, journalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "inventory-key"
	}
	defer clear(journalKey)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "issuer-key"
	}
	defer clear(issuerKey)
	snap := upgradeSnapshot{1, pin.NodeID, hash(installIntentBytes(p)), pin.InstallReceiptSHA256, pin.InstallReceiptSHA256}
	body, err := json.Marshal(snap)
	if err != nil {
		return "initial-snapshot"
	}
	signature := ed25519.Sign(journalKey, append([]byte(upgradeSnapshotDomain), body...))
	envelope, err := json.Marshal(signedUpgradeSnapshot{snap, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return "initial-envelope"
	}
	statement, err := json.Marshal(upgradeIssuerStatement{pin.NodeID, pin.InstallReceiptSHA256,
		hash([]byte(initial.RuntimeTrust)), 0, pin.Head.SHA256})
	if err != nil {
		return "initial-issuer"
	}
	// Neither signer accepts a proposed head, digest or history. Require
	// four different challenges, in the order imposed by the real verifier.
	const order = "ijji"
	seen := map[[32]byte]bool{}
	check := func(step context.Context, role byte, node string, nonce [32]byte) bool {
		if upgradeReviewExpired(step) || node != pin.NodeID || len(seen) >= len(order) ||
			order[len(seen)] != role || nonce == ([32]byte{}) || seen[nonce] {
			return false
		}
		seen[nonce] = true
		return true
	}
	in.catalog = upgradeCurrentSource{Initial: initial, NodeID: pin.NodeID, Witness: inventory,
		Releases: map[string]upgradeReleaseArchive{initial.ManifestSHA256: archive},
		Fetch: func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
			if !check(step, 'j', node, nonce) {
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			r := upgradeCurrentReply{Envelope: string(envelope), Proofs: []string{}}
			r.Signature = ed25519.Sign(journalKey, upgradeCurrentMessage(nonce, "", r.digest()))
			return r, nil
		}}
	in.witness = upgradeIssuerWitness{Key: issuer, Fetch: func(step context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		if install != pin.InstallReceiptSHA256 || !check(step, 'i', node, nonce) {
			return upgradeIssuerHead{}, nil, ErrRecoveryRequired
		}
		msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
		return pin.Head, ed25519.Sign(issuerKey, append(msg, statement...)), nil
	}}
	observer, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	wrong := pin
	wrong.Head.Count++
	if bad, err := in.genesisVerifier(observer, wrong, enrolled.LeafDER); err != ErrRecoveryRequired || bad != nil || len(seen) != 0 {
		return "changed-genesis"
	}
	verify, err := in.genesisVerifier(observer, pin, enrolled.LeafDER)
	if err != nil || verify == nil || len(seen) != 0 {
		return "prepare-genesis"
	}
	if use != nil {
		first.in = in
		if why := use(ctx, observer, cancel, first, verify); why != "" {
			return why
		}
		if len(seen) != len(order) {
			return "genesis-challenges"
		}
		return ""
	}
	lease, err := verify(ctx)
	if err != nil || lease == nil {
		switch len(seen) {
		case 0:
			return "before-issuer"
		case 1:
			return "before-inventory"
		case 2:
			return "genesis-probe"
		case 3:
			return "inventory-recheck"
		default:
			return "genesis-recheck"
		}
	}
	defer lease.Close()
	proof, ok := lease.Evidence()
	if !ok || len(seen) != len(order) || proof.NodeID != pin.NodeID || proof.InstallReceiptSHA256 != pin.InstallReceiptSHA256 ||
		proof.ExecutionPublicKey != pin.ExecutionPublicKey || proof.KeyID != executiongrant.KeyIDFor(pin.ExecutionPublicKey) ||
		proof.Sequence != 0 || proof.CanonicalBytes != 0 || proof.HeadSHA256 != pin.Head.SHA256 ||
		proof.GenerationSHA256 != enrolled.Generation || !proof.CertificateExpires.Equal(expiry) ||
		proof.ObservedAt.IsZero() || proof.CheckedAt.Before(proof.ObservedAt) || proof.CheckedAt.After(time.Now()) {
		return "genesis-evidence"
	}
	if retry, err := verify(ctx); err != ErrRecoveryRequired || retry != nil {
		if retry != nil {
			retry.Close()
		}
		return "genesis-reused"
	}
	// This descriptor was opened separately from the lock held by the
	// verifier. Losing the observer invalidates evidence synchronously,
	// while the consumer still owns DATA until Close.
	if probeINS01VMData(in) != unix.EWOULDBLOCK {
		return "genesis-unlocked"
	}
	cancel()
	if _, ok := lease.Evidence(); ok || lease.Context().Err() == nil || probeINS01VMData(in) != unix.EWOULDBLOCK {
		return "genesis-loss"
	}
	lease.Close()
	if probeINS01VMData(in) != nil || len(seen) != len(order) {
		return "genesis-release"
	}
	return ""
}

// probeINS01VMData uses the installation observer's independent open
// description. Only contention proves exclusion. A successful probe must
// immediately release the lock, even when contention was expected.
func probeINS01VMData(in installedObservationInput) error {
	if err := unix.Flock(int(in.state.data.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if unix.Flock(int(in.state.data.Fd()), unix.LOCK_UN) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
