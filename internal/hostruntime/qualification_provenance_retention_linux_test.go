//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// retentionCaptures writes synthetic but fully valid captures (and signed
// acceptances) into a real protected root workspace. Each capture is the
// template with a new challenge ID and shifted times; the lane journal gets
// the matching smoke records only when journal is set (lookups need them).
type retentionCaptures struct {
	pin      *qualificationWorkspacePin
	root     string
	journal  string
	template QualificationProvenance
	signer   *executiongrant.Signer
	node     string
}

func (r *retentionCaptures) capture(t testing.TB, id string, at time.Time) QualificationProvenance {
	t.Helper()
	d := at.Sub(r.template.CompletedAt)
	p := r.template
	receipt := p.Receipt
	receipt.OperationID = id
	receipt.StartedAt = receipt.StartedAt.Add(d)
	receipt.CompletedAt = receipt.CompletedAt.Add(d)
	p.Receipt, p.ReceiptSHA256 = receipt, snapshotHash(receipt)
	p.StartedAt, p.CompletedAt = p.StartedAt.Add(d), at
	if !p.Valid() {
		t.Fatal("invalid synthetic capture", id)
	}
	if err := writeQualificationProvenance(r.pin, p); err != nil {
		t.Fatalf("capture %s: %v", id, err)
	}
	if r.journal != "" {
		if err := writeExclusive(r.journal, id+".intent.json", intent{GenerationSHA256: receipt.GenerationSHA256, OperationID: id, ProfileSHA256: receipt.ProfileSHA256, StartedAt: receipt.StartedAt}); err != nil {
			t.Fatal(err)
		}
		if err := writeExclusive(r.journal, id+".receipt.json", receipt); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func (r *retentionCaptures) accept(t testing.TB, p QualificationProvenance, epoch int64, at time.Time) {
	t.Helper()
	a := QualificationProvenanceAcceptance{Version: 1, NodeID: r.node, ChallengeID: p.Receipt.OperationID, Epoch: epoch, GenerationSHA256: p.Lane.hash(), ReceiptSHA256: p.ReceiptSHA256, ProvenanceSHA256: p.SHA256(), AcceptedAt: at, ValidUntil: at.Add(15 * time.Minute)}
	g, err := r.signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), a.NodeID, a.GenerationSHA256, a.ChallengeID, at, at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	record := AcceptedQualificationProvenance{Version: 1, Acceptance: a, Grant: g}
	if !record.ValidFor(p, r.signer.PublicKey()) {
		t.Fatal("invalid synthetic acceptance")
	}
	raw, _ := json.Marshal(record)
	if err = os.WriteFile(filepath.Join(r.root, "qualification-provenance", a.ChallengeID+".accepted.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func (r *retentionCaptures) names(t testing.TB) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.root, "qualification-provenance"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (r *retentionCaptures) captures(t testing.TB) int {
	n := 0
	for _, name := range r.names(t) {
		if strings.HasSuffix(name, ".capture.json") {
			n++
		}
	}
	return n
}

// newRetentionCaptures builds a protected root workspace below HOME with no
// capture yet; the template is a real capture taken by captureQualification.
func newRetentionCaptures(t testing.TB) *retentionCaptures {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("qualification fixtures use the root home directory")
	}
	tt, ok := t.(*testing.T)
	if !ok {
		t.Fatal("fixture needs *testing.T")
	}
	root, lane, observe, execute := qualificationProvenanceFixture(tt)
	if _, err := captureQualification(context.Background(), root, lane, testID, observe, execute); err != nil {
		t.Fatal(err)
	}
	pin, err := pinQualificationWorkspace(root.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pin.Close)
	template, err := readQualificationProvenance(pin, testID)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root.Workspace, "qualification-provenance", testID+".capture.json")); err != nil {
		t.Fatal(err)
	}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	return &retentionCaptures{pin: pin, root: root.Workspace, template: template, signer: signer, node: "node"}
}

// The ceiling this change removes: without retention the 257th renewal is
// refused, which ends qualification renewal (and checkpoint/transition
// operations once acceptance lapses) after about 2.6 days.
func TestQualificationProvenanceCapIsTheBackstopWithoutRetention(t *testing.T) {
	r := newRetentionCaptures(t)
	at := time.Now().UTC().Add(-100 * time.Hour)
	for i := 0; i < qualificationProvenanceMaxRecords; i++ {
		r.capture(t, retentionID(i), at.Add(time.Duration(i)*retentionStep))
	}
	p := r.template
	p.Receipt.OperationID = retentionID(qualificationProvenanceMaxRecords)
	p.ReceiptSHA256 = snapshotHash(p.Receipt)
	if err := writeQualificationProvenance(r.pin, p); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("257th capture: %v", err)
	}
	// One prune (nothing references the old captures) makes room again.
	if _, err := pruneQualificationProvenance(context.Background(), r.pin, nil, "", at.Add(qualificationProvenanceMaxRecords*retentionStep)); err != nil {
		t.Fatal(err)
	}
	if n := r.captures(t); n != qualificationProvenanceRetainNewest {
		t.Fatalf("%d captures after prune", n)
	}
	if err := writeQualificationProvenance(r.pin, p); err != nil {
		t.Fatal("capture after prune", err)
	}
}

// TestQualificationProvenanceRetentionLongRunOnDisk runs 320 renewals (about
// 3.2 days of the node's cadence) through the real writer, the real signed
// acceptance format and the real prune, with checkpoints suspended along the
// way and a helper upgrade. No renewal is refused, the directory stays small,
// and every checkpoint's source still binds at the end.
func TestQualificationProvenanceRetentionLongRunOnDisk(t *testing.T) {
	r := newRetentionCaptures(t)
	ctx := context.Background()
	start := time.Now().UTC().Add(-100 * time.Hour)
	type checkpointRef struct {
		ref    qualificationManifestRef
		source QualificationProvenance
	}
	var checkpoints []checkpointRef
	lane := r.template.Lane
	maxCaptures := 0
	for i := 0; i < 320; i++ {
		at := start.Add(time.Duration(i) * retentionStep)
		var manifests []qualificationManifestRef
		for _, c := range checkpoints {
			manifests = append(manifests, c.ref)
		}
		if _, err := pruneQualificationProvenance(ctx, r.pin, manifests, retentionID(i), at.Add(-time.Minute)); err != nil {
			t.Fatalf("renewal %d prune: %v", i, err)
		}
		if i == 200 {
			// A new lane generation (as after a helper upgrade) for every later capture.
			lane.CgroupInode++
			r.template.Root.CgroupInode++
			r.template.Lane = lane
			r.template.Receipt.HostGeneration = &lane
			r.template.Receipt.GenerationSHA256 = lane.hash()
		}
		p := r.capture(t, retentionID(i), at)
		if i%11 != 5 {
			r.accept(t, p, int64(i+1), at.Add(time.Second))
		}
		if n := r.captures(t); n > maxCaptures {
			maxCaptures = n
		}
		if i%23 == 9 {
			ref := qualificationManifestRef{NodeID: r.node, NodeGenerationSHA256: p.Lane.hash(), CreatedAt: at.Add(time.Minute)}
			scan, err := scanQualificationCaptures(ctx, r.pin)
			if err != nil {
				t.Fatal(err)
			}
			window := qualificationSourceWindowIDs(scan.records, ref)
			if len(window) == 0 {
				t.Fatalf("checkpoint at renewal %d has no source", i)
			}
			source, err := readQualificationProvenance(r.pin, window[0])
			if err != nil {
				t.Fatal(err)
			}
			checkpoints = append(checkpoints, checkpointRef{ref, source})
		}
	}
	bound := qualificationProvenanceRetainNewest + 1 + 6 + qualificationSourceWindow*len(checkpoints)
	if maxCaptures > bound {
		t.Fatalf("%d captures retained, bound %d", maxCaptures, bound)
	}
	for i, c := range checkpoints {
		if err := requireQualificationSourceWindowRef(ctx, r.pin, c.ref, c.source); err != nil {
			t.Fatalf("checkpoint %d source no longer binds: %v", i, err)
		}
		if _, _, err := readQualificationAcceptance(r.pin, c.source, r.signer.PublicKey()); err != nil {
			t.Fatalf("checkpoint %d source acceptance: %v", i, err)
		}
	}
	t.Logf("320 renewals, %d checkpoints: at most %d captures on disk (bound %d, cap %d)", len(checkpoints), maxCaptures, bound, qualificationProvenanceMaxRecords)
}

// retentionFleetCaptures adds older and newer synthetic captures, with lane
// journals and signed acceptances, to a protected transition fixture. The
// older ones are all valid source candidates for the fixture's checkpoint.
func retentionFleetCaptures(t *testing.T, f *PersistentFleet, signer *executiongrant.Signer, node string) (*retentionCaptures, []QualificationProvenance) {
	t.Helper()
	pin, err := pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pin.Close)
	source, err := readQualificationProvenance(pin, strings.Repeat("a1", 16))
	if err != nil {
		t.Fatal(err)
	}
	r := &retentionCaptures{pin: pin, root: f.p.Workspace, journal: filepath.Join(f.qualification.profile.Workspace, "operations"), template: source, signer: signer, node: node}
	var older []QualificationProvenance
	for i := 0; i < 30; i++ {
		at := source.CompletedAt.Add(-time.Hour - time.Duration(i)*retentionStep)
		p := r.capture(t, retentionID(i), at)
		r.accept(t, p, 1, at.Add(time.Second))
		older = append(older, p)
	}
	return r, older
}

// The suspended checkpoint's source capture (and the rest of its window), the
// transition target and the newest captures survive pruning; the transition
// still resolves its protected evidence afterwards and the older candidates
// are gone. Without pruning an older candidate is refused as a source.
func TestQualificationRetentionKeepsSuspendedCheckpointSourceForTransition(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	for _, kind := range []string{"pruned", "unpruned-older-source"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, observe, signer := transitionProtectedPreparationSignedFixture(t, nil)
			ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
			r, older := retentionFleetCaptures(t, f, signer, c.Evidence.NodeID)
			orphan := filepath.Join(f.p.Workspace, "qualification-provenance", strings.Repeat("e5", 16)+".accepted.json")
			if err := os.WriteFile(orphan, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			q := TransitionEvidenceRequest{Version: 1, NodeID: c.Evidence.NodeID, Manifest: c.Manifest, PriorOwnership: c.PriorOwnership, Policy: c.Policy, SourceChallengeID: strings.Repeat("a1", 16), TargetChallengeID: strings.Repeat("b2", 16)}
			if kind == "unpruned-older-source" {
				os.Remove(orphan)
				// older[0] is in the window (second newest candidate); older[5]
				// is a valid candidate outside it and must not bind.
				q.SourceChallengeID = older[0].Receipt.OperationID
				if _, err := f.assembleTransitionEvidenceObserved(ctx, q, public, observe); err != nil {
					t.Fatal("in-window older source refused", err)
				}
				q.SourceChallengeID = older[5].Receipt.OperationID
				if _, err := f.assembleTransitionEvidenceObserved(ctx, q, public, observe); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("out-of-window source accepted: %v", err)
				}
				return
			}
			entries, err := f.entries()
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			manifests, err := f.qualificationManifestRefsLocked(ctx, entries)
			if err == nil && (len(manifests) != 1 || manifests[0] != qualificationManifestRefOf(c.Manifest)) {
				err = fmt.Errorf("manifests %+v", manifests)
			}
			if err == nil {
				err = f.pruneQualificationProvenanceLocked(ctx, entries, "")
			}
			f.mu.Unlock()
			if err != nil {
				t.Fatal("prune", err)
			}
			names := r.names(t)
			want := map[string]bool{}
			for _, id := range []string{strings.Repeat("a1", 16), strings.Repeat("b2", 16)} {
				want[id+".capture.json"], want[id+".accepted.json"] = true, true
			}
			// Newest 8 = target, source, older[0..5]; the window adds nothing new.
			for i := 0; i < 6; i++ {
				want[older[i].Receipt.OperationID+".capture.json"], want[older[i].Receipt.OperationID+".accepted.json"] = true, true
			}
			if len(names) != len(want) {
				t.Fatalf("kept %v", names)
			}
			for _, n := range names {
				if !want[n] {
					t.Fatalf("unexpected survivor %s in %v", n, names)
				}
			}
			if _, err = f.assembleTransitionEvidenceObserved(ctx, q, public, observe); err != nil {
				t.Fatal("evidence after prune", err)
			}
			f.mu.Lock()
			pins, err := f.resolveTransitionProvenanceLocked(ctx, c, public, observe)
			f.mu.Unlock()
			if err != nil {
				t.Fatal("transition provenance after prune", err)
			}
			pins.Close()
			now := time.Now().UTC()
			preparation, err := f.prepareTransitionResumeObserved(ctx, TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, public, observe)
			if err != nil {
				t.Fatal("prepare after prune", err)
			}
			// A prepared session defers the next prune entirely.
			f.mu.Lock()
			deferred := f.pruneQualificationProvenanceLocked(ctx, entries, "")
			session := f.transitionResumeSessions[preparation.SessionID]
			f.mu.Unlock()
			if !errors.Is(deferred, errQualificationPruneDeferred) {
				t.Fatalf("prune with a prepared session: %v", deferred)
			}
			session.mu.Lock()
			session.closeLocked()
			session.mu.Unlock()
		})
	}
}

// The current-helper retirement of the same suspended checkpoint still
// validates and executes after pruning.
func TestQualificationRetentionKeepsRetirementSource(t *testing.T) {
	f, c, a := currentRetirementFixture(t)
	// Older candidates: the window computation never checks their issuer, so
	// any signer serves; only the bound source's signature is verified.
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	r, older := retentionFleetCaptures(t, f, signer, c.Resume.Manifest.Source.NodeID)
	entries, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	err = f.pruneQualificationProvenanceLocked(context.Background(), entries, "")
	f.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	execution, err := prepareCurrentFixture(t, f, c, a)
	if err != nil {
		t.Fatal("prepare after prune", err)
	}
	result, err := f.RetireCheckpointResume(context.Background(), execution)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("retire after prune", err)
	}
	for i, p := range older {
		_, err := os.Stat(filepath.Join(r.root, "qualification-provenance", p.Receipt.OperationID+".capture.json"))
		if kept := err == nil; kept != (i < 6) {
			t.Fatalf("older capture %d kept=%v", i, kept)
		}
	}
}

func retentionDigest(names []string) string {
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:])
}

// qualificationPruneCrashInput is the prune death child's input.
type qualificationPruneCrashInput struct {
	Root      string                     `json:"root"`
	Manifests []qualificationManifestRef `json:"manifests"`
	Now       time.Time                  `json:"now"`
}

// hjQualificationPrune is the matrix row for the prune sequence: 14 renewals
// (12 never accepted), one suspended checkpoint whose source window is
// renewals 3 and 2, and an orphan acceptance. Retention keeps renewals 2, 3
// and 6..13 with their acceptances; these are the payload, which no
// power-loss state, death or I/O error may lose (there is no deletion
// intent). Renewals 0, 1, 4, 5, their acceptances and the orphan go.
func hjQualificationPrune(t *testing.T) (*hjFixture, qualificationPruneCrashInput) {
	t.Helper()
	r := newRetentionCaptures(t)
	base := time.Now().UTC().Add(-10 * time.Hour)
	var kept []string
	for i := 0; i < 14; i++ {
		at := base.Add(time.Duration(i) * retentionStep)
		p := r.capture(t, retentionID(i), at)
		keep := i == 2 || i == 3 || i >= 6
		if keep {
			kept = append(kept, retentionID(i)+".capture.json")
		}
		if i != 12 {
			r.accept(t, p, int64(i+1), at.Add(time.Second))
			if keep {
				kept = append(kept, retentionID(i)+".accepted.json")
			}
		}
	}
	if err := os.WriteFile(filepath.Join(r.root, "qualification-provenance", strings.Repeat("e5", 16)+".accepted.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	sort.Strings(kept)
	in := qualificationPruneCrashInput{Root: r.root, Manifests: []qualificationManifestRef{{NodeID: r.node, NodeGenerationSHA256: r.template.Lane.hash(), CreatedAt: base.Add(3*retentionStep + time.Minute)}}, Now: base.Add(13*retentionStep + time.Minute)}
	var payload []string
	for _, name := range kept {
		payload = append(payload, filepath.Join(r.root, "qualification-provenance", name))
	}
	digest := retentionDigest(kept)
	ctx := context.Background()
	fx := &hjFixture{
		roots:   []string{r.root},
		payload: payload,
		attempt: func(bool) (string, error) {
			pin, err := pinQualificationWorkspace(in.Root)
			if err != nil {
				return "", err
			}
			defer pin.Close()
			if _, err = pruneQualificationProvenance(ctx, pin, in.Manifests, "", in.Now); err != nil {
				return "", err
			}
			if got := r.names(t); retentionDigest(got) != digest {
				return "", fmt.Errorf("prune left %v", got)
			}
			return digest, nil
		},
		// Like every production reader of the directory, the lookup counts
		// the listing only after a directory barrier.
		lookup: func() (string, bool, error) {
			pin, err := pinQualificationWorkspace(in.Root)
			if err != nil {
				return "", false, err
			}
			defer pin.Close()
			if err = qualificationCaptureBarrier(pin); err != nil {
				return "", false, err
			}
			if retentionDigest(r.names(t)) != digest {
				return "", false, nil
			}
			return digest, true, nil
		},
		refused: hjRefusedRecovery,
	}
	return fx, in
}

func TestQualificationPruneCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_QUALIFICATION_PRUNE_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in qualificationPruneCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	pin, err := pinQualificationWorkspace(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	armJournalDeath(t)
	_, err = pruneQualificationProvenance(context.Background(), pin, in.Manifests, "", in.Now)
	t.Fatalf("crash boundary not reached: %v", err)
}

// The prune reads every record (data fsync each, one directory barrier),
// then removes each pruned capture before its acceptance, then the orphan,
// and makes the removals durable with one directory fsync; every operation
// goes through the seam. An injected error at any operation is returned and
// a replay converges without losing a kept record.
func TestQualificationPruneReportsEveryOperationThroughTheSeam(t *testing.T) {
	fx, in := hjQualificationPrune(t)
	dir := filepath.Join(in.Root, "qualification-provenance")
	ino := hjInode(t, dir)
	ops, err := recordSeam(t, nil, func() error { _, e := fx.attempt(true); return e })
	if err != nil {
		t.Fatal(err)
	}
	var unlinks []string
	reads, barriers := 0, 0
	for i, op := range ops {
		if op.err != nil {
			t.Fatalf("operation %d failed: %+v", i, op)
		}
		switch {
		case op.kind == "fsync" && strings.HasPrefix(op.label, "read:"):
			if barriers != 0 || len(unlinks) != 0 {
				t.Fatalf("record read after the barrier or a removal: %+v", ops)
			}
			reads++
		case op.kind == "dirfsync" && op.label == "read:qualification-provenance" && op.ino == ino:
			barriers++
		case op.kind == "unlink":
			if barriers != 1 {
				t.Fatalf("removal before the read barrier: %+v", ops)
			}
			unlinks = append(unlinks, strings.TrimPrefix(op.label, "qualification-prune:"))
		case op.kind == "dirfsync" && op.label == "qualification-prune" && op.ino == ino && i == len(ops)-1:
		default:
			t.Fatalf("unexpected operation %d: %+v", i, op)
		}
	}
	// 14 captures and 13 acceptances read; the orphan is never opened.
	want := []string{retentionID(1) + ".capture.json", retentionID(1) + ".accepted.json", retentionID(0) + ".capture.json", retentionID(0) + ".accepted.json"}
	want = append([]string{retentionID(5) + ".capture.json", retentionID(5) + ".accepted.json", retentionID(4) + ".capture.json", retentionID(4) + ".accepted.json"}, want...)
	want = append(want, strings.Repeat("e5", 16)+".accepted.json")
	if reads != 27 || barriers != 1 || fmt.Sprint(unlinks) != fmt.Sprint(want) || ops[len(ops)-1].label != "qualification-prune" {
		t.Fatalf("reads %d barriers %d unlinks %v", reads, barriers, unlinks)
	}
	// Nothing left to prune: one scan and its barrier, no removal.
	ops, err = recordSeam(t, nil, func() error { _, e := fx.attempt(false); return e })
	if err != nil || len(ops) != len(fx.payload)+1 || ops[len(ops)-1].label != "read:qualification-provenance" {
		t.Fatalf("idle prune: %v %+v", err, ops)
	}
	for i := 0; i < reads+1+len(want)+1; i++ {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-after=%v", i, after), func(t *testing.T) {
				fx, _ := hjQualificationPrune(t)
				n := -1
				_, err := recordSeam(t, func(op durableOp) error {
					if !op.Done {
						n++
					}
					if n == i && op.Done == after {
						return unix.EIO
					}
					return nil
				}, func() error { _, e := fx.attempt(true); return e })
				if !errors.Is(err, unix.EIO) {
					t.Fatalf("injected EIO not returned: %v", err)
				}
				// The listing is final only once the last removal ran (an
				// ambiguous commit); the replay then only adds the barrier.
				last := reads + len(want)
				if _, found, _ := fx.lookup(); found && i < last || found && i == last && !after {
					t.Fatalf("prune complete despite EIO at %d", i)
				}
				for _, p := range fx.payload {
					if _, err := os.Stat(p); err != nil {
						t.Fatalf("kept record lost: %v", err)
					}
				}
				if _, err = hjReplay(fx); err != nil {
					t.Fatal("replay", err)
				}
			})
		}
	}
}

// resign rewrites an existing acceptance under r.signer (same acceptance,
// new grant), so a fixture's own captures and synthetic ones share one issuer.
func (r *retentionCaptures) resign(t *testing.T, id string) {
	t.Helper()
	path := filepath.Join(r.root, "qualification-provenance", id+".accepted.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record AcceptedQualificationProvenance
	if err = json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	a := record.Acceptance
	if record.Grant, err = r.signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), a.NodeID, a.GenerationSHA256, a.ChallengeID, a.AcceptedAt, a.AcceptedAt.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(record)
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// Every source binding accepts an older candidate inside the manifest's
// source window and refuses one outside it (both are otherwise valid: same
// generation, completed before the checkpoint, signed by the configured
// issuer for the checkpoint's node). Retention may delete the latter, so no
// binding may depend on it.
func TestQualificationSourceWindowGatesEveryBinding(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	public := signer.PublicKey()
	type outcome struct {
		inside, outside error
	}
	cases := map[string]func(t *testing.T) outcome{
		"transition-launch": func(t *testing.T) outcome {
			f, c, _, observe, _ := transitionProtectedPreparationSignedFixture(t, nil)
			r, older := retentionFleetCaptures(t, f, signer, c.Evidence.NodeID)
			r.resign(t, strings.Repeat("a1", 16))
			r.resign(t, strings.Repeat("b2", 16))
			ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
			bind := func(p QualificationProvenance) error {
				c2 := c
				env, err := p.EnvironmentForCompatibility(c.Evidence.Source.Compatibility)
				if err != nil {
					return err
				}
				c2.Evidence.Source = env
				c2.Proof.EvidenceSHA256 = c2.Evidence.SHA256()
				if !c2.Valid() {
					t.Fatal("swapped-source command invalid")
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				pins, err := f.resolveTransitionProvenanceLocked(ctx, c2, public, observe)
				if err == nil {
					pins.Close()
				}
				return err
			}
			return outcome{bind(older[0]), bind(older[5])}
		},
		"current-retirement": func(t *testing.T) outcome {
			f, c, a := currentRetirementFixture(t)
			r, older := retentionFleetCaptures(t, f, signer, c.Resume.Manifest.Source.NodeID)
			r.resign(t, strings.Repeat("a1", 16))
			a.public = public
			bind := func(p QualificationProvenance) error {
				c2 := c
				c2.HistoricalProvenanceSHA256 = p.SHA256()
				_, err := prepareCurrentFixture(t, f, c2, a)
				// A prepared session would bind the next attempt's helper pins.
				f.mu.Lock()
				var sessions []*checkpointResumeRetirementSession
				for _, s := range f.resumeRetirementSessions {
					sessions = append(sessions, s)
				}
				f.mu.Unlock()
				for _, s := range sessions {
					s.mu.Lock()
					s.closeLocked()
					s.mu.Unlock()
				}
				return err
			}
			return outcome{bind(older[0]), bind(older[5])}
		},
		"ordinary-recovery": func(t *testing.T) outcome {
			f, c, _ := ordinaryRecoveryDiskFixture(t)
			r, older := retentionFleetCaptures(t, f, signer, c.Resume.Manifest.Source.NodeID)
			r.resign(t, strings.Repeat("a1", 16))
			bind := func(p QualificationProvenance) error {
				c2 := c
				c2.HistoricalProvenanceSHA256 = p.SHA256()
				policy := *f.ordinaryRecoveryPolicy
				policy.HistoricalProvenanceSHA256 = c2.HistoricalProvenanceSHA256
				source, err := f.pinOrdinaryRecoverySource(context.Background(), c2, policy, public)
				if err == nil {
					source.Close()
				}
				return err
			}
			return outcome{bind(older[0]), bind(older[5])}
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			o := run(t)
			if o.inside != nil {
				t.Fatal("in-window source refused:", o.inside)
			}
			if !errors.Is(o.outside, ErrRecoveryRequired) {
				t.Fatal("out-of-window source:", o.outside)
			}
		})
	}
}

// runQualification prunes before the run, so a node already at the cap can
// renew. With a checkpoint publication in flight the prune is deferred (every
// file stays) and its cause is reported with a failed run.
func TestRunQualificationPrunesBeforeTheNextCapture(t *testing.T) {
	r := newRetentionCaptures(t)
	f := laneTestFleet(t)
	f.p.Workspace = r.root
	at := time.Now().UTC().Add(-100 * time.Hour)
	for i := 0; i < qualificationProvenanceMaxRecords; i++ {
		r.capture(t, retentionID(i), at.Add(time.Duration(i)*retentionStep))
	}
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	stop := errors.New("stop after observing the directory")
	seen := -1
	execute := func(context.Context, Profile, string, PolicyObserver) (Receipt, error) {
		seen = r.captures(t)
		return Receipt{}, stop
	}
	if _, err := f.runQualification(context.Background(), retentionID(999), policy, execute); !errors.Is(err, stop) || errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if seen != qualificationProvenanceRetainNewest {
		t.Fatalf("run saw %d captures", seen)
	}
	for i := 0; i < 5; i++ {
		r.capture(t, retentionID(400+i), at.Add(time.Duration(400+i)*retentionStep))
	}
	f.mu.Lock()
	f.checkpointActivities = map[string]*fleetCheckpointActivity{"owner": {done: make(chan struct{})}}
	f.mu.Unlock()
	if _, err := f.runQualification(context.Background(), retentionID(998), policy, execute); !errors.Is(err, stop) || !errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if seen != qualificationProvenanceRetainNewest+5 {
		t.Fatalf("deferred prune removed captures: %d", seen)
	}
}

// A manifest that cannot be read fails the prune before anything is removed:
// its source window is unknown. A store directory without a manifest (a
// collection in progress) cannot bind a source and is skipped.
func TestQualificationPruneFailsClosedOnAnUnreadableManifest(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	for _, kind := range []string{"corrupt", "symlink", "collecting"} {
		t.Run(kind, func(t *testing.T) {
			f, c, _, _, signer := transitionProtectedPreparationSignedFixture(t, nil)
			r, _ := retentionFleetCaptures(t, f, signer, c.Evidence.NodeID)
			before := r.names(t)
			store := filepath.Join(f.managers[c.Manifest.Source.DiskOwnerOperationID].p.Workspace, "checkpoint-artifacts")
			// A second, otherwise empty checkpoint directory.
			dir := filepath.Join(store, strings.Repeat("7c", 16))
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "corrupt":
				if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"version":1}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(filepath.Join(store, c.Manifest.CheckpointID, "manifest.json"), filepath.Join(dir, "manifest.json")); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := f.entries()
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			err = f.pruneQualificationProvenanceLocked(context.Background(), entries, "")
			f.mu.Unlock()
			if kind == "collecting" {
				if err != nil || len(r.names(t)) >= len(before) {
					t.Fatalf("prune with a manifest-less store directory: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("prune ignored an unreadable manifest")
			}
			if after := r.names(t); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatalf("failed prune removed records: %d -> %d", len(before), len(after))
			}
		})
	}
}

// After a helper restart an owner with only suspended checkpoints has no
// loaded manager; its store is found through its fleet entry
// (<fleet>/<owner>/checkpoint-artifacts). A manifest there whose window lies
// outside every other retention rule keeps exactly that window, and the
// window still binds.
func TestQualificationPruneKeepsWindowsInUnloadedOwnerStores(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	f, c, _, _, signer := transitionProtectedPreparationSignedFixture(t, nil)
	r, older := retentionFleetCaptures(t, f, signer, c.Evidence.NodeID)
	owner := c.Manifest.Source.DiskOwnerOperationID
	delete(f.managers, owner)
	store := filepath.Join(f.dir, owner, "checkpoint-artifacts")
	old := c.Manifest
	old.CheckpointID = strings.Repeat("6d", 16)
	old.CreatedAt = older[20].CompletedAt.Add(time.Minute)
	if !old.Valid() {
		t.Fatal("invalid synthetic manifest")
	}
	raw, _ := json.Marshal(old)
	for _, dir := range []string{filepath.Join(f.dir, owner), store, filepath.Join(store, old.CheckpointID)} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(store, old.CheckpointID, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	entries, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	refs, err := f.qualificationManifestRefsLocked(ctx, entries)
	if err == nil && (len(refs) != 1 || refs[0] != qualificationManifestRefOf(old)) {
		err = fmt.Errorf("manifests %+v", refs)
	}
	if err == nil {
		err = f.pruneQualificationProvenanceLocked(ctx, entries, "")
	}
	f.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range older {
		_, err := os.Stat(filepath.Join(r.root, "qualification-provenance", p.Receipt.OperationID+".capture.json"))
		if kept, want := err == nil, i < 6 || i == 20 || i == 21; kept != want {
			t.Fatalf("older capture %d kept=%v", i, kept)
		}
	}
	for _, p := range older[20:22] {
		if err := requireQualificationSourceWindowRef(ctx, r.pin, qualificationManifestRefOf(old), p); err != nil {
			t.Fatal("window source after prune:", err)
		}
	}
}
