package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

func TestVerifyAcceptedQualificationGenerationAt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root-owned workspace")
	}
	f, p, c, s := provenanceAcceptanceFixture(t)
	grant, err := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, c.AcceptedAt, c.AcceptedAt.Add(30*time.Second))
	deletedPairCheck(t, err)
	_, err = f.AcceptQualificationProvenance(t.Context(), c, grant, s.PublicKey())
	deletedPairCheck(t, err)
	ws, err := os.Open(f.p.Workspace)
	deletedPairCheck(t, err)
	defer ws.Close()
	deletedPairCheck(t, unix.Flock(int(ws.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	verify := func(ctx context.Context) (string, error) {
		return VerifyAcceptedQualificationGenerationAt(ctx, ws, f.p, c.NodeID, s.PublicKey(), c.ChallengeID, c.ReceiptSHA256)
	}
	acceptance := func(ctx context.Context) (QualificationProvenanceAcceptance, error) {
		return VerifyAcceptedQualificationAt(ctx, ws, f.p, c.NodeID, s.PublicKey(), c.ChallengeID, c.ReceiptSHA256)
	}
	var zero QualificationProvenanceAcceptance
	before := strictDamageTree(t, f.p.Workspace)
	if got, err := verify(t.Context()); err != nil || got != p.Lane.SHA256() {
		t.Fatal(got, err)
	}
	if got, err := acceptance(t.Context()); err != nil || got != c {
		t.Fatal(got, err)
	}
	if !slices.Equal(before, strictDamageTree(t, f.p.Workspace)) {
		t.Fatal("modified workspace")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := acceptance(ctx); got != zero || !errors.Is(err, context.Canceled) {
		t.Fatal(got, err)
	}
	if got, err := verify(ctx); got != "" || !errors.Is(err, context.Canceled) {
		t.Fatal(got, err)
	}
	if got, err := VerifyAcceptedQualificationGenerationAt(t.Context(), ws, f.p, c.NodeID, s.PublicKey(), "../challenge", c.ReceiptSHA256); got != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal(got, err)
	}
	refuse := func() {
		t.Helper()
		if got, err := acceptance(t.Context()); got != zero || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal(got, err)
		}
		if got, err := verify(t.Context()); got != "" || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal(got, err)
		}
	}
	provenance := filepath.Join(f.p.Workspace, qualificationProvenanceDirectory, c.ChallengeID)
	lane := filepath.Join(f.p.Workspace, "qualification", "operations", c.ChallengeID)
	for _, file := range []string{provenance + ".capture.json", provenance + ".accepted.json", lane + ".receipt.json", lane + ".intent.json"} {
		deletedPairCheck(t, os.Rename(file, file+".saved"))
		refuse()
		deletedPairCheck(t, os.Symlink(file+".saved", file))
		refuse()
		deletedPairCheck(t, os.Remove(file))
		deletedPairCheck(t, os.Link(file+".saved", file))
		refuse()
		deletedPairCheck(t, os.Remove(file+".saved"))
		deletedPairCheck(t, os.Chmod(file, 0644))
		refuse()
		deletedPairCheck(t, os.Chmod(file, 0600))
		if got, err := verify(t.Context()); err != nil || got != c.GenerationSHA256 {
			t.Fatal(got, err)
		}
	}
	// Changing just the epoch leaves the generation intact but breaks the signature.
	path := provenance + ".accepted.json"
	original, err := os.ReadFile(path)
	deletedPairCheck(t, err)
	var edited AcceptedQualificationProvenance
	deletedPairCheck(t, json.Unmarshal(original, &edited))
	edited.Acceptance.Epoch++
	raw, err := json.Marshal(edited)
	deletedPairCheck(t, err)
	deletedPairCheck(t, os.WriteFile(path, raw, 0600))
	refuse()
	deletedPairCheck(t, os.WriteFile(path, original, 0600))
	if got, err := acceptance(t.Context()); err != nil || got != c {
		t.Fatal(got, err)
	}
	// Keep both journal files, substitute just the qualification directory.
	dir := filepath.Join(f.p.Workspace, "qualification")
	deletedPairCheck(t, os.Rename(dir, dir+".old"))
	deletedPairCheck(t, os.Mkdir(dir, 0700))
	deletedPairCheck(t, os.Rename(dir+".old/operations", dir+"/operations"))
	refuse()
	_, err = ws.Stat()
	deletedPairCheck(t, err)
}
