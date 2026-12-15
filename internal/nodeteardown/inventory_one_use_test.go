package nodeteardown

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

// Test-only model of a trusted issuer and an independent claimant. Both
// receive authenticated observations. No record in this fixture is itself
// authority. A successful claim would still need the complete locked review.
type reviewBinding struct {
	Actor, Challenge, NodeID, InstallPlanSHA256, GenerationSHA256 string
	ExportSHA256, CheckpointSHA256, DecisionSHA256                string
	InventoryKey, WitnessKey                                      [32]byte
	Qualification                                                 inventoryQualification
	Snapshot                                                      uint64
	IssuedAt, ExpiresAt                                           int64
}

func bindReview(a inventoryAuthority, signed inventoryExport, local inventoryObservation, witness ed25519.PublicKey, checkpoint []byte) (reviewBinding, error) {
	var c inventoryClaims
	head := a.OrdinaryAssignments
	anchor := head.Anchor
	expected, err := json.Marshal(head)
	if err != nil || !bytes.Equal(expected, checkpoint) || !anchor.WithinReviewLimit() || anchor.Hash == [32]byte{} ||
		!hexDigest.MatchString(head.AssignmentsSHA256) || anchor.NodeID != local.NodeID ||
		anchor.InstallPlanSHA256 != local.InstallPlanSHA256 || anchor.GenerationSHA256 != local.AcceptedGenerationSHA256 ||
		!a.PlatformAdmin || a.Disabled || !a.independentKeys() ||
		len(witness) != ed25519.PublicKeySize || bytes.Equal(a.PublicKey, witness) ||
		a.Qualification.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(witness) ||
		FileSHA256(signed.Body) != a.ExportSHA256 || !ed25519.Verify(a.PublicKey, signed.Body, signed.Signature) ||
		json.Unmarshal(signed.Body, &c) != nil || c.Kind != inventoryExportKind || c.NodeID != a.NodeID || c.NodeID != local.NodeID ||
		c.InstallPlanSHA256 != a.InstallPlanSHA256 || c.InstallPlanSHA256 != local.InstallPlanSHA256 ||
		c.Generation.SHA256() != local.AcceptedGenerationSHA256 || c.QualificationChallengeID != a.Qualification.QualificationChallengeID ||
		c.Actor != a.Actor || c.Snapshot != a.Snapshot || c.Challenge != a.Challenge {
		return reviewBinding{}, errInventoryPreview
	}
	return reviewBinding{
		Actor: a.Actor, Challenge: a.Challenge, NodeID: a.NodeID, InstallPlanSHA256: a.InstallPlanSHA256,
		GenerationSHA256: local.AcceptedGenerationSHA256, ExportSHA256: a.ExportSHA256,
		CheckpointSHA256: FileSHA256(checkpoint), DecisionSHA256: FileSHA256(local.Decision),
		InventoryKey: [32]byte(a.PublicKey), WitnessKey: [32]byte(witness), Qualification: a.Qualification,
		Snapshot: a.Snapshot, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt,
	}, nil
}

// The fixture owns a private t.TempDir outside any workspace. Only the
// challenge identifies a slot. Never open an existing slot for writing,
// including after a failed sync or a process exit before the first write.
func (b reviewBinding) record(dir string, issue bool, clock func() time.Time) error {
	start := clock()
	if !hexDigest.MatchString(b.Challenge) || b.IssuedAt <= 0 || b.IssuedAt > start.Unix() ||
		start.Unix() >= b.ExpiresAt || b.ExpiresAt-b.IssuedAt > 300 {
		return errInventoryPreview
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	digest := FileSHA256(append([]byte("shapebox/test-only/inventory-review/v1\x00"), raw...))
	path := filepath.Join(dir, b.Challenge)
	if !issue {
		pin, err := os.ReadFile(path)
		if err != nil || string(pin) != digest {
			return errInventoryPreview
		}
		path += ".spent"
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(digest)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		return err
	}
	if end := clock(); end.Before(start) || end.Unix() >= b.ExpiresAt {
		return errInventoryPreview
	}
	return nil
}

// A fresh copy of the test binary has no issuer or claimant memory.
// The parent supplies a private working directory and a synthetic binding.
func TestInventoryClaimRestart(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_REVIEW_RESTART") != "1" {
		return
	}
	var b reviewBinding
	if err := json.NewDecoder(os.Stdin).Decode(&b); err != nil || !hexDigest.MatchString(b.Challenge) {
		t.Fatal("invalid synthetic binding")
	}
	if _, err := os.Lstat(b.Challenge + ".spent"); err != nil {
		t.Fatal(err)
	}
	if err := b.record(".", false, func() time.Time { return time.Unix(b.IssuedAt, 0) }); !errors.Is(err, os.ErrExist) {
		t.Fatal("expected replay refusal after restart", err)
	}
	t.Log("restart refused replay")
}

func testOneUseInventory(t *testing.T, a inventoryAuthority, signed inventoryExport, local inventoryObservation, witness ed25519.PublicKey, now time.Time) {
	clock := func() time.Time { return now }
	bind := func(t *testing.T, a inventoryAuthority) reviewBinding {
		t.Helper()
		checkpoint, err := json.Marshal(a.OrdinaryAssignments)
		if err != nil {
			t.Fatal(err)
		}
		b, err := bindReview(a, signed, local, witness, checkpoint)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	original := bind(t, a)
	restart := func(t *testing.T, dir string) {
		t.Helper()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(t.Context(), exe, "-test.run=^TestInventoryClaimRestart$", "-test.v")
		child.Dir = dir
		child.Env = append(os.Environ(), "SHAPEBOX_TEST_REVIEW_RESTART=1")
		child.Stdin = bytes.NewReader(raw)
		out, err := child.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("restart refused replay")) {
			t.Fatalf("restart: %v %s", err, out)
		}
	}
	issue := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := original.record(dir, true, clock); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("authority and independent checkpoint", func(t *testing.T) {
		checkpoint, err := json.Marshal(a.OrdinaryAssignments)
		if err != nil {
			t.Fatal(err)
		}
		refuse := func(authority inventoryAuthority, export inventoryExport, key ed25519.PublicKey, retained []byte) {
			t.Helper()
			got, err := bindReview(authority, export, local, key, retained)
			if err != errInventoryPreview || got != (reviewBinding{}) {
				t.Fatal("unexpected binding", err)
			}
		}
		disabled := a
		disabled.Disabled = true
		refuse(disabled, signed, witness, checkpoint)
		ordinary := a
		ordinary.PlatformAdmin = false
		refuse(ordinary, signed, witness, checkpoint)
		shared := a
		shared.Qualification.ExecutionPublicKey = base64.RawURLEncoding.EncodeToString(a.PublicKey)
		refuse(shared, signed, witness, checkpoint)
		refuse(a, signed, a.PublicKey, checkpoint)
		refuse(a, inventoryExport{Body: signed.Body}, witness, checkpoint)
		refuse(a, signed, witness, append(checkpoint, '\n'))
	})

	t.Run("same tip with different assignment", func(t *testing.T) {
		dir := issue(t)
		set, _ := assignmenttest.Mixed()
		set.Owners[0].ProjectID = set.Owners[1].ProjectID
		changed := a
		changed.OrdinaryAssignments.AssignmentsSHA256 = set.SHA256()
		other := bind(t, changed)
		if other.CheckpointSHA256 == original.CheckpointSHA256 || changed.OrdinaryAssignments.Anchor != a.OrdinaryAssignments.Anchor {
			t.Fatal("wrong changed checkpoint fixture")
		}
		if !errors.Is(other.record(dir, true, clock), os.ErrExist) || other.record(dir, false, clock) != errInventoryPreview {
			t.Fatal("rebound issued challenge")
		}
		if err := original.record(dir, false, clock); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("scope", func(t *testing.T) {
		dir := issue(t)
		for name, change := range map[string]func(*reviewBinding){
			"actor":         func(b *reviewBinding) { b.Actor += "-other" },
			"node":          func(b *reviewBinding) { b.NodeID += "-other" },
			"challenge":     func(b *reviewBinding) { b.Challenge = FileSHA256([]byte("other")) },
			"plan":          func(b *reviewBinding) { b.InstallPlanSHA256 = FileSHA256([]byte("other")) },
			"generation":    func(b *reviewBinding) { b.GenerationSHA256 = FileSHA256([]byte("other")) },
			"decision":      func(b *reviewBinding) { b.DecisionSHA256 = FileSHA256([]byte("other")) },
			"inventory":     func(b *reviewBinding) { b.ExportSHA256 = FileSHA256([]byte("other")) },
			"inventory key": func(b *reviewBinding) { b.InventoryKey[0] ^= 1 },
			"witness key":   func(b *reviewBinding) { b.WitnessKey[0] ^= 1 },
			"execution key": func(b *reviewBinding) {
				b.Qualification.ExecutionPublicKey = base64.RawURLEncoding.EncodeToString(b.InventoryKey[:])
			},
			"qualification": func(b *reviewBinding) { b.Qualification.QualificationChallengeID = FileSHA256([]byte("other"))[:32] },
			"snapshot":      func(b *reviewBinding) { b.Snapshot++ },
			"expiry":        func(b *reviewBinding) { b.ExpiresAt-- },
		} {
			b := original
			change(&b)
			if b.record(dir, false, clock) != errInventoryPreview {
				t.Errorf("accepted changed %s", name)
			}
		}
		if original.record(issue(t), false, func() time.Time { return now.Add(300 * time.Second) }) != errInventoryPreview {
			t.Fatal("claimed at expiry")
		}
		if err := original.record(dir, false, clock); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("simultaneous claims and reopen", func(t *testing.T) {
		dir := issue(t)
		const n = 16
		start, results := make(chan struct{}), make(chan error, n)
		for range n {
			go func() {
				<-start
				results <- original.record(dir, false, clock)
			}()
		}
		close(start)
		wins := 0
		for range n {
			if err := <-results; err == nil {
				wins++
			} else if !errors.Is(err, os.ErrExist) {
				t.Error(err)
			}
		}
		if wins != 1 || !errors.Is(bind(t, a).record(dir, false, clock), os.ErrExist) {
			t.Fatal("challenge reuse", wins)
		}
		restart(t, dir)
	})

	t.Run("expiry during claim", func(t *testing.T) {
		dir := issue(t)
		sample := now
		err := original.record(dir, false, func() time.Time {
			at := sample
			sample = time.Unix(original.ExpiresAt, 0)
			return at
		})
		if err != errInventoryPreview || !errors.Is(bind(t, a).record(dir, false, clock), os.ErrExist) {
			t.Fatal("late claim was granted or reusable")
		}
	})

	t.Run("interrupted write", func(t *testing.T) {
		dir := issue(t)
		if err := os.WriteFile(filepath.Join(dir, original.Challenge+".spent"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(bind(t, a).record(dir, false, clock), os.ErrExist) {
			t.Fatal("reused incomplete claim")
		}
		restart(t, dir)
	})
}
