//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The fixture publisher gets only the public comparison record. The
// independently computed digest stays with the parent through child exit.
func TestPairedProvisionPublisher(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_PROVISION_WRITER") != "1" {
		t.Skip("requires a provision writer descriptor")
	}
	f := os.NewFile(3, "provision")
	if f == nil {
		t.Fatal("missing provision descriptor")
	}
	n, err := io.Copy(f, io.LimitReader(os.Stdin, 17<<10))
	if err != nil || n == 0 || n >= 17<<10 || f.Sync() != nil || f.Close() != nil {
		t.Fatal("publishing supervisor record")
	}
}

func publishPairedProvision(t *testing.T, ctx context.Context, state pairedRevalidation, review qualifiedPlanReview, key [32]byte) pairedSupervisorProvision {
	t.Helper()
	a := provisionPairedReservation(t, state.expected)
	raw, err := a.provisionBytes(state, review, key)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "authority")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := pairedSupervisorProvision{filepath.Join(dir, "record"), sha256.Sum256(raw), a}
	f, err := os.OpenFile(p.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	step, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(step, exe, "-test.run=^TestPairedProvisionPublisher$")
	cmd.Env = []string{"SHAPEBOX_TEST_PROVISION_WRITER=1"}
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdin = bytes.NewReader(raw)
	err = cmd.Run()
	if f.Close() != nil || err != nil || step.Err() != nil {
		t.Fatal("supervisor publisher failed", err)
	}
	return p
}

func TestPairedSupervisorProvision(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	local, signer, _, _ := pairedHTTPFixture(t)
	selector, anchor := qualifiedSelectorFixture(t)
	_, inventory, approvals := pairedRecordFixture([]byte("export"))
	state := pairedRevalidation{
		pins: anchor.Pins, witness: anchor.Witness, expected: anchor.Expected,
		candidate: teardownAssignmentReview{inventory: inventory}, approvals: approvals,
	}
	key := local.Plan.ResponseKey
	review := qualifiedPlanReview{pin: selector.Enrollment, client: local.Client}
	review.pin.Certificate = review.client.Certificate
	review.pin.CSRSHA256 = hex.EncodeToString(review.client.CSR[:])
	p := publishPairedProvision(t, ctx, state, review, key)
	refuse := func(p pairedSupervisorProvision, state pairedRevalidation, review qualifiedPlanReview, key [32]byte) {
		t.Helper()
		if s, err := p.open(ctx, state, review, key); s != nil || err != ErrConflict {
			t.Fatal("accepted changed provision")
		}
	}
	wrong := p
	wrong.digest = [32]byte{}
	refuse(wrong, state, review, key)
	wrong.digest[0] = 1
	refuse(wrong, state, review, key)
	wrong = p
	wrong.authority = provisionPairedReservation(t, state.expected)
	refuse(wrong, state, review, key)
	changed := state
	changed.approvals[0], changed.approvals[1] = changed.approvals[1], changed.approvals[0]
	refuse(p, changed, review, key)
	changed = state
	changed.witness[0] ^= 1
	refuse(p, changed, review, key)
	other := review
	other.client.Sequence++
	refuse(p, state, other, key)
	other = review
	other.pin.TTLSeconds++
	refuse(p, state, other, key)
	refuse(p, state, review, [32]byte{89})

	// A mismatched file cannot consume the slot, even with correct pins.
	original, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(original)
	tampered[0] ^= 1
	if err := os.WriteFile(p.path, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	refuse(p, state, review, key)
	if err := os.WriteFile(p.path, original, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := p.open(ctx, state, review, key)
	if err != nil {
		t.Fatal("original slot lost before admission", err)
	}
	defer s.closeProvision()
	for i := byte(1); i <= 2; i++ {
		msg, err := state.expected.Message([32]byte{i})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := s.respond(msg, func(step context.Context, _ teardownproof.PairedChallenge, _ [32]byte, _ serviceReviewBinding, b []byte) ([]byte, error) {
			sign := s.requestSigner(b, func(_ context.Context, input []byte) ([]byte, error) {
				if i != 1 {
					t.Fatal("replacement reached signer")
				}
				return ed25519.Sign(signer, input), nil
			})
			if i == 2 {
				if err := os.Rename(p.path, p.path+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p.path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			return sign(step, b)
		})
		if i == 1 && (err != nil || !ed25519.Verify(key[:], msg, reply)) {
			t.Fatal("original provision rejected", err)
		}
		if i == 2 && (err != ErrConflict || reply != nil || s.live()) {
			t.Fatal("replacement after admission accepted")
		}
	}
	refuse(p, state, review, key)
}
