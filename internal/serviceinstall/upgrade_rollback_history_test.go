package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func fullRollbackRecords(t *testing.T, f *upgradeFixture, n int, target Plan, from []byte) (map[string]string, upgradegrant.RollbackReceipt) {
	t.Helper()
	p := f.e.Installed
	restored := f.e.Generation
	restored.CgroupInode++
	stages := append(upgradegrant.CompletedStages()[:n], "rollback_intent")
	records := upgradeRecords(t, f, upgradeReplayAttempt{Stages: stages, Outcome: "rolled_back"})
	var compact upgradeJournalReceipt
	if !canonicalUpgradeRecord(records["receipt.json"], &compact) {
		t.Fatal("missing rollback chain")
	}
	e := upgradegrant.Completion{
		Version: 1, Class: "ii", Ready: "not_claimed",
		FromManifestSHA256: f.initial.ManifestSHA256, ToManifestSHA256: f.b.ManifestSHA256,
		FromGenerationSHA256: f.b.GenerationSHA256, ToGenerationSHA256: restored.SHA256(),
	}
	for i := range stages {
		e.StageTimes = append(e.StageTimes, f.now.Add(time.Duration(i)*time.Second))
	}
	add := func(path, digest string, mode uint32) {
		e.Files = append(e.Files, upgradegrant.ReceiptFile{Path: path, SHA256: digest, Mode: mode, Device: 1, Inode: uint64(200 + len(e.Files))})
	}
	add(configRoot+"/preflight.json", hash(from), 0600)
	units := installationUnits(p)
	slices.Sort(units)
	for _, unit := range units {
		path := unitPath(unit)
		raw, ok := InstalledFileBytes(p, path)
		if !ok {
			t.Fatal("missing original unit", path)
		}
		add(path, hash(raw), 0644)
	}
	add(installedAgentPath(target), target.Agent.SHA256, 0555)
	r := upgradegrant.RollbackReceipt{
		UnverifiedReceipt: upgradegrant.UnverifiedReceipt{
			Binding: compact.Binding, Stages: stages, LastStageSHA256: compact.LastStageSHA256,
			Outcome: "rolled_back", Evidence: e,
		},
		RestoredCgroupInode: restored.CgroupInode, VerifiedAt: f.now.Add(time.Minute),
	}
	return records, r
}

// Use full receipts for the two supported restart points. The existing
// installation head still precedes this append, even on a successful restore.
func rollbackExitReceipt(t *testing.T, f *upgradeFixture, tail upgradeInterruptedTail, n int, outcome string) string {
	t.Helper()
	target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
	if !ok {
		t.Fatal("invalid rollback target")
	}
	from, _, ok := upgradedPreflights(f.e.Installed, target, f.initial)
	if !ok {
		t.Fatal("missing source preflight")
	}
	records, r := fullRollbackRecords(t, f, n, target, from)
	delete(records, "receipt.json")
	if !maps.Equal(records, tail.Records) || !r.Valid() {
		t.Fatal("rollback prefix differs")
	}
	if outcome == "rolled_back" {
		return string(upgradeJSON(t, r))
	}
	failed := upgradegrant.RollbackFailureReceipt(r.UnverifiedReceipt)
	failed.Outcome = outcome
	failed.Evidence.ToGenerationSHA256 = ""
	if !failed.Valid() {
		t.Fatal("invalid failure receipt")
	}
	return string(upgradeJSON(t, failed))
}

func checkRollbackExitReceipt(t *testing.T, tail upgradeInterruptedTail, outcome string) {
	t.Helper()
	raw := tail.Records["receipt.json"]
	last := hash([]byte(tail.Records["rollback_intent.json"]))
	_, r, settled := decodeSettledReceipt(raw)
	if outcome == "rolled_back" {
		if !settled || r == nil || r.LastStageSHA256 != last || r.Binding.PlanSHA256 != tail.Reviewed {
			t.Fatal("lost rollback proof")
		}
		return
	}
	var failed upgradegrant.RollbackFailureReceipt
	if settled || !canonicalUpgradeRecord(raw, &failed) || !failed.Valid() || failed.LastStageSHA256 != last || failed.Binding.PlanSHA256 != tail.Reviewed {
		t.Fatal("wrong rollback failure evidence")
	}
}

// Sign each mutated history independently so the snapshot signature cannot
// mask a missing receipt, file, generation or predecessor check.
func TestRollbackSnapshotHistory(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	_, publisher, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, catalog := archiveUpgradeWithKey(t, f, "new", publisher)
	initialUpgradeFixtureWithKey(t, f, catalog, publisher)
	legacyInitialRelease(t, f, catalog, publisher)
	witness, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := f.e.Installed
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("invalid target")
	}
	from, to, ok := upgradedPreflights(p, target, f.initial)
	if !ok || hash(from) == hash(to) {
		t.Fatal("missing preflight change")
	}
	restored := f.e.Generation
	restored.CgroupInode++
	for _, fault := range []string{
		"swap", "candidate", "unapproved", "wrong_manifest", "wrong_agent", "head", "wrong_link", "broken_stage",
		"source", "target", "preflight", "unit", "staged_agent", "from_generation", "generation", "inode",
		"intent_time", "future", "noncanonical", "missing_proof", "missing_target",
	} {
		t.Run(fault, func(t *testing.T) {
			n := 8
			if fault == "swap" {
				n = 6
			}
			if fault == "swap" || fault == "candidate" {
				prior, tail := interruptedUpgradeFixture(t, f, n)
				addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
				if checkUpgradeRollbackIntent(prior, tail) != nil {
					t.Fatal("invalid initial rollback intent")
				}
				for _, outcome := range []string{"rolled_back", "rollback_failed"} {
					tail.Records["receipt.json"] = rollbackExitReceipt(t, f, tail, n, outcome)
					checkRollbackExitReceipt(t, tail, outcome)
					delete(tail.Records, "receipt.json")
				}
			}
			records, r := fullRollbackRecords(t, f, n, target, from)
			stages := r.Stages
			s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: maps.Clone(catalog), Witness: witness}
			s.rollbackSource = legacyNodeSource{f.initial.ManifestSHA256, p.Agent.SHA256}
			other := hash([]byte("different"))
			switch fault {
			case "unapproved":
				s.rollbackSource = legacyNodeSource{}
			case "wrong_manifest":
				s.rollbackSource.manifest = other
			case "wrong_agent":
				s.rollbackSource.agent = target.Agent.SHA256
			case "wrong_link":
				r.LastStageSHA256 = other
			case "broken_stage":
				records["swapped.json"] = records["staged.json"]
			case "source":
				r.Evidence.FromManifestSHA256 = other
			case "target":
				r.Evidence.ToManifestSHA256 = other
			case "preflight":
				r.Evidence.Files[0].SHA256 = hash(to)
			case "unit":
				r.Evidence.Files[1].SHA256 = other
			case "staged_agent":
				agent := &r.Evidence.Files[len(r.Evidence.Files)-1]
				agent.Path, agent.SHA256 = installedAgentPath(p), p.Agent.SHA256
			case "from_generation":
				r.Evidence.FromGenerationSHA256 = other
			case "generation":
				r.Evidence.ToGenerationSHA256 = other
			case "inode":
				r.RestoredCgroupInode++
			case "intent_time":
				r.Evidence.StageTimes[0] = f.now.Add(time.Millisecond)
			case "future":
				r.VerifiedAt = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
			case "missing_target":
				delete(s.Releases, f.b.ManifestSHA256)
			}
			if !r.Valid() {
				t.Fatal("expected a well-formed receipt")
			}
			records["receipt.json"] = string(upgradeJSON(t, r))
			if fault == "noncanonical" {
				records["receipt.json"] += "\n"
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(p)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
			if fault == "head" {
				snapshot.HeadSHA256 = other
			}
			proof := upgradeHistoricalProof{f.e, f.now}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, proof))}}
			if fault == "missing_proof" {
				reply.Proofs = nil
			}
			scan := func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				a, err := verify(records)
				if err != nil {
					return nil, err
				}
				return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
			}
			h, err := s.verifySnapshotHistory(t.Context(), reply, scan)
			if fault != "swap" && fault != "candidate" {
				if err != ErrRecoveryRequired || !reflect.DeepEqual(h, verifiedUpgradeHistory{}) {
					t.Fatal("invalid history returned a projection", err)
				}
				return
			}
			if err != nil || h.snapshot != snapshot || len(h.used) != 1 || h.used[f.b.AuthorizationSHA256] != f.a.ID {
				t.Fatal("missing witnessed consumption", err)
			}
			if fault == "candidate" {
				testRollbackSnapshotSigner(t, s, key, snapshot, reply, scan, f.sign(t), records["receipt.json"], r.Binding.PlanSHA256, restored.BootID, restored.SHA256())
			}
			responder := fixtureCurrentResponder(s, key, &reply, scan)
			s.Fetch = responder.reply
			used, err := s.verifyScan(t.Context(), scan)
			if err != nil || !maps.Equal(used, h.used) {
				t.Fatal("fresh challenge lost rollback consumption", err)
			}
			reader := s
			reader.rollbackSource = legacyNodeSource{}
			if got, err := reader.verifyScan(t.Context(), scan); err != ErrRecoveryRequired || got != nil {
				t.Fatal("reader relied on responder approval", err)
			}
			responder.catalog.rollbackSource = legacyNodeSource{}
			requireCurrentRefusal(t, t.Context(), responder, s.NodeID, [32]byte{1})
			// Isolate the downgrade rule with an otherwise eligible compact attempt.
			prior, err := s.initialPins(t.Context(), snapshot)
			if err != nil {
				t.Fatal(err)
			}
			attempt := upgradeReplayAttempt{Outcome: "rolled_back", Stages: stages}
			control := prior
			if !control.advanceHistory(proof, attempt, f.initial, f.b.ManifestSHA256, s.rollbackSource, nil, records["plan.json"]) {
				t.Fatal("compact baseline rejected")
			}
			prior.restoredGeneration = proof.Generation.SHA256()
			before := prior
			if prior.advanceHistory(proof, attempt, f.initial, f.b.ManifestSHA256, s.rollbackSource, nil, records["plan.json"]) || !reflect.DeepEqual(before, prior) {
				t.Fatal("compact rollback weakened restored generation requirement")
			}
			pins := h.pins
			if pins.plan != p.Digest || pins.manifestSHA256 != f.initial.ManifestSHA256 || pins.release != f.initial.Version ||
				!pins.sourceWithoutCompat || pins.installedPreflightSHA256 != hash(from) ||
				!slices.Equal(pins.retainedAgents, []string{p.Agent.SHA256, target.Agent.SHA256}) {
				t.Fatal("rollback lost original installation or staged release")
			}
			next := f.e
			next.Generation = restored
			next.Host.ObservedAt = r.VerifiedAt
			next.HeadReceiptSHA256, next.Consumed = snapshot.HeadSHA256, h.used
			if !pins.matches(next) {
				t.Fatal("restored observation rejected at verification time")
			}
			if _, _, ok := pins.target(next, f.initial); ok {
				t.Fatal("reused staged release")
			}
			next.Host.ObservedAt = r.VerifiedAt.Add(-time.Nanosecond)
			if pins.matches(next) {
				t.Fatal("accepted observation preceding health verification")
			}
			next.Host.ObservedAt = r.VerifiedAt.Add(time.Second)
			next.Generation = f.e.Generation
			if pins.matches(next) {
				t.Fatal("accepted pre-rollback generation")
			}
		})
	}
}

// Compare the witness output to a separately signed successor. All records
// and proofs in this fixture are valid before the individual fault.
func testRollbackSnapshotSigner(t *testing.T, s upgradeCurrentSource, key ed25519.PrivateKey, snapshot upgradeSnapshot, want upgradeCurrentReply, scan upgradeScanner, auth []byte, receipt, plan, boot, generation string) {
	t.Helper()
	initial := snapshot
	initial.HeadSHA256 = initial.InstallReceiptSHA256
	empty := func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		return upgradeConsumption{}, nil
	}
	const heartbeat = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
	window, rows := healthJournalFixture()
	window.bootID = boot
	for _, row := range rows {
		row["_BOOT_ID"] = strings.ReplaceAll(boot, "-", "")
	}
	rows[2]["MESSAGE"], rows[3]["MESSAGE"] = heartbeat, heartbeat
	raw := encodeHealthJournal(t, rows)
	if window.verifyLegacy(raw) != nil {
		t.Fatal("invalid health fixture")
	}
	baseline := nodeHealthBaseline{bootID: boot, plan: plan, cursor: window.cursor, digest: anchorDigest(raw), from: window.from}
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix := initialUpgradeIssuerHead(snapshot.NodeID, snapshot.InstallReceiptSHA256)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prefix.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}))
	other := hash(nil)
	for _, fault := range []string{
		"stable", "no_dispatch", "late_dispatch", "issuer", "issuer_prefix", "late_issuer", "missing_grant", "predecessor", "install", "head", "proposal_proof", "extra_proof", "historical", "receipt", "generation",
		"one_heartbeat", "anchor", "plan", "invocation", "approval", "key_overlap", "missing_attempt",
		"signature", "cancel", "late_head", "late_journal", "late_scan",
	} {
		t.Run("sign_"+fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			head := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, initial)), Proofs: []string{}}
			prior := fixtureCurrentResponder(s, key, &head, empty)
			prior.issuer = issuer
			proposal := rollbackSnapshotProposal{previous: head.digest(), snapshot: snapshot, proofs: slices.Clone(want.Proofs)}
			evidence := rollbackWitnessEvidence{dispatch: window.from, historical: want.Proofs[0], receipt: receipt, journal: string(raw), baseline: baseline, window: window, generation: generation}
			reads, signs := 0, 0
			signer := rollbackSnapshotSigner{prior: prior, scan: scan, observe: func(context.Context) (rollbackWitnessEvidence, error) {
				reads++
				return evidence, nil
			}}
			signer.issuerPrefix = prefix
			signer.rows = []string{row}
			signer.fetchIssuer = func(_ context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				head := upgradeIssuerHead{1, hash([]byte(row))}
				if fault == "issuer" || fault == "late_issuer" && signs > 0 || fault == "missing_grant" {
					head = prefix
				}
				body := upgradeJSON(t, upgradeIssuerStatement{node, install, hash([]byte(s.Initial.RuntimeTrust)), head.Count, head.SHA256})
				msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
				return head, ed25519.Sign(issuerKey, append(msg, body...)), nil
			}
			switch fault {
			case "no_dispatch":
				evidence.dispatch = 0
			case "late_dispatch":
				evidence.dispatch = window.started + 1
			case "issuer_prefix":
				signer.issuerPrefix.SHA256 = other
			case "missing_grant":
				signer.rows = nil

			case "predecessor":
				proposal.previous = other
			case "install":
				proposal.snapshot.InstallIntentSHA256 = other
			case "head":
				proposal.snapshot.HeadSHA256 = other
			case "proposal_proof":
				proposal.proofs[0] += " "
			case "extra_proof":
				proposal.proofs = append(proposal.proofs, evidence.historical)
			case "historical":
				evidence.historical += " "
			case "receipt":
				evidence.receipt += " "
			case "generation":
				evidence.generation = other
			case "one_heartbeat":
				evidence.journal = string(encodeHealthJournal(t, rows[:3]))
			case "anchor":
				evidence.baseline.digest = other
			case "plan":
				evidence.baseline.plan = other
			case "invocation":
				evidence.window.invocation = strings.Repeat("b", 32)
			case "approval":
				signer.prior.catalog.rollbackSource = legacyNodeSource{}
			case "key_overlap":
				signer.prior.issuer = s.Witness
			case "missing_attempt":
				signer.scan = empty
			case "late_scan":
				signer.scan = func(snap upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
					if signs != 0 {
						return nil, ErrRecoveryRequired
					}
					return scan(snap, verify)
				}
			}
			signer.prior.sign = func(step context.Context, msg []byte) ([]byte, error) {
				signs++
				sig, err := prior.sign(step, msg)
				switch fault {
				case "signature":
					sig[0] ^= 1
				case "cancel":
					cancel()
				case "late_head":
					head.Proofs = []string{evidence.historical}
				case "late_journal":
					// Still a valid heartbeat pair with the same anchor.
					evidence.journal = strings.Replace(evidence.journal, "62000000", "61000000", 1)
					if evidence.journal == string(raw) || window.verifyLegacy([]byte(evidence.journal)) != nil {
						t.Fatal("invalid second journal fixture")
					}
				}
				return sig, err
			}
			got, err := signer.signRollback(ctx, proposal)
			if fault == "stable" {
				if err != nil || signs != 1 || reads < 2 || !reflect.DeepEqual(got, want) || head.digest() != proposal.previous {
					t.Fatal("wrong signed successor or changed predecessor", err, signs, reads)
				}
				testRollbackPromotion(t, signer, got, snapshot)
				return
			}
			if err != ErrRecoveryRequired || !reflect.DeepEqual(got, upgradeCurrentReply{}) {
				t.Fatal("released uncertain rollback snapshot", err)
			}
			switch fault {
			case "late_issuer", "signature", "cancel", "late_head", "late_journal", "late_scan":
				if signs != 1 {
					t.Fatal("did not reach signing boundary")
				}
			default:
				if signs != 0 {
					t.Fatal("signed invalid evidence")
				}
			}
		})
	}
}

// Promotion reads a previously signed successor. A failed advancement
// can leave the new pin committed, so never try to undo or repeat it.
func testRollbackPromotion(t *testing.T, original rollbackSnapshotSigner, signed upgradeCurrentReply, snapshot upgradeSnapshot) {
	t.Helper()
	testRollbackStorage(t, original, signed)
	testRollbackRecovery(t, original, signed)
	previous, next := original.prior.latest, signed.digest()
	for _, fault := range []string{
		"stable", "wrong_pin", "already_current", "malformed", "signature", "challenge", "proof", "extra_proof", "no_issuer", "no_approval", "health", "staged_error",
		"conflict", "lost_reply", "unchanged_pin", "late_pin", "late_proof", "late_health", "late_cancel",
	} {
		t.Run("promote_"+fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			signer := original
			signer.prior.sign = func(context.Context, []byte) ([]byte, error) {
				t.Fatal("promotion invoked signer")
				return nil, ErrRecoveryRequired
			}
			pin := previous
			head := signed
			head.Proofs = slices.Clone(signed.Proofs)
			switch fault {
			case "wrong_pin":
				pin = hash(nil)
			case "already_current":
				pin = next
			case "malformed":
				head.Envelope += " "
			case "signature":
				_, other, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				head.Envelope = string(signUpgradeSnapshot(t, other, snapshot))
			case "challenge":
				head.Signature = []byte{1}
			case "proof":
				head.Proofs[0] += " "
			case "extra_proof":
				head.Proofs = append(head.Proofs, signed.Proofs[0])
			case "no_issuer":
				signer.fetchIssuer = nil
			case "no_approval":
				signer.prior.catalog.rollbackSource = legacyNodeSource{}
			}
			advances, stageReads, pinReads := 0, 0, 0
			signer.observe = func(step context.Context) (rollbackWitnessEvidence, error) {
				e, err := original.observe(step)
				if fault == "health" || fault == "late_health" && advances > 0 {
					e.dispatch = 0
				}
				return e, err
			}
			staged := func(context.Context) (upgradeCurrentReply, error) {
				stageReads++
				if fault == "staged_error" {
					return head, ErrRecoveryRequired
				}
				return head, nil
			}
			current := func(context.Context) (string, error) {
				pinReads++
				return pin, nil
			}
			advance := func(_ context.Context, from, to string) error {
				advances++
				if advances != 1 || from != previous || to != next || pin != previous || pinReads == 0 || stageReads == 0 {
					t.Fatal("unexpected pin transition", advances)
				}
				if fault == "conflict" {
					pin = hash(nil)
					return ErrRecoveryRequired
				}
				if fault == "unchanged_pin" {
					return nil
				}
				pin = to
				switch fault {
				case "lost_reply":
					return ErrRecoveryRequired
				case "late_pin":
					pin = hash(nil)
				case "late_proof":
					head.Proofs[0] += " "
				case "late_cancel":
					cancel()
				}
				return nil
			}
			got, err := signer.promoteRollback(ctx, staged, current, advance)
			if fault == "stable" {
				if err != nil || got != next || pin != next || advances != 1 || stageReads < 2 || pinReads < 2 {
					t.Fatal("missing verified promotion", err, advances, stageReads, pinReads)
				}
				if again, err := signer.promoteRollback(ctx, staged, current, advance); err != ErrRecoveryRequired || again != "" || advances != 1 {
					t.Fatal("promoted the same successor twice", err)
				}
				return
			}
			if err != ErrRecoveryRequired || got != "" {
				t.Fatal("accepted uncertain promotion", err)
			}
			switch fault {
			case "lost_reply", "late_proof", "late_health", "late_cancel":
				if advances != 1 || pin != next {
					t.Fatal("lost committed successor", advances)
				}
			case "conflict", "late_pin":
				if advances != 1 || pin != hash(nil) {
					t.Fatal("overwrote competing pin", advances)
				}
			case "unchanged_pin":
				if advances != 1 || pin != previous {
					t.Fatal("missing pin readback", advances)
				}
			default:
				if advances != 0 {
					t.Fatal("advanced without authority", advances)
				}
			}
		})
	}
}
