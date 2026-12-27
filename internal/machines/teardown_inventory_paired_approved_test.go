//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestPairedSupervisorApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	restart, anchor := restartCustodyFixture(t)
	selector, _ := qualifiedSelectorFixture(t)
	_, inventory, approvals := pairedRecordFixture([]byte("export"))
	state := pairedRevalidation{
		pins: anchor.Pins, witness: anchor.Witness, expected: anchor.Expected,
		candidate: teardownAssignmentReview{inventory: inventory}, approvals: approvals,
	}
	record, digest, err := encodePairedRecord(state.expected, inventory, approvals)
	if err != nil || digest != anchor.RecordPin {
		t.Fatal("invalid original record", err)
	}
	dir := filepath.Join(t.TempDir(), "records")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "record")
	if err := os.WriteFile(path, record, 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := restart.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	local, _, _, _ := pairedHTTPFixture(t)
	local.Expected = anchor.Expected
	local.Client.Certificate = selector.Enrollment.Certificate
	if _, err := hex.Decode(local.Client.CSR[:], []byte(selector.Enrollment.CSRSHA256)); err != nil {
		t.Fatal(err)
	}
	install := anchor.Pins.Scope.Installation
	local.Plan.PlanFile, local.Plan.Intent, local.Plan.Complete, local.Plan.DataIdentity = install.PlanFile, install.Intent, install.Complete, install.DataIdentity
	local.Plan.ResponseKey = anchor.ResponseKey
	local.Plan.Signature = sha256.Sum256(inventory.Signature)
	review := qualifiedPlanReview{pin: selector.Enrollment, client: local.Client}
	approved, err := pairedSupervisorDigest(state, review, anchor.ResponseKey, anchor.LockedReview)
	if err != nil || approved == [32]byte{} {
		t.Fatal("missing supervisor digest", err)
	}
	authority := teardownAssignmentAuthority{
		Retained: anchor.Pins.Tip, Witness: bytes.Clone(anchor.Witness[:]),
		Fetch: func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error) {
			t.Fatal("unexpected witness request")
			return teardownAssignmentAnchor{}, nil, ErrConflict
		},
	}
	open := func(t *testing.T, purpose teardownproof.QualifiedPurpose) *pairedPlanIssuer {
		t.Helper()
		selection := pairedIssuerSelection{
			purpose: purpose, selector: restart.SelectorPath, selectorPin: pin,
			record: path, anchor: restart.AnchorPath, fetch: restart.reply,
		}
		challenge := local
		challenge.Purpose = purpose
		raw, err := challenge.Encode([32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		held, err := selection.openQualifiedChallenge(ctx, challenge, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(held.close)
		if !held.matchesApproval(approved, authority, false) || held.matchesApproval(approved, authority, true) {
			t.Fatal("wrong original approval or missing custody accepted")
		}
		return held
	}
	for _, name := range []string{"enrollment", "sequence", "locked review", "response key", "witness", "admin", "record", "observation"} {
		t.Run(name, func(t *testing.T) {
			held := open(t, teardownproof.QualifiedReview)
			other, client, key, locked := state, review, anchor.ResponseKey, anchor.LockedReview
			switch name {
			case "enrollment":
				client.pin.TTLSeconds++
			case "sequence":
				client.client.Sequence++
			case "locked review":
				locked[0] ^= 1
			case "response key":
				key[31] ^= 1
			case "witness":
				other.witness[31] ^= 1
			case "admin":
				other.pins.Keys[1][0] ^= 1
				other.pins.Keys[1][1] = 2
			case "record":
				other.approvals[0] = bytes.Clone(other.approvals[0])
				other.approvals[0][0] ^= 1
			case "observation":
				other.expected.Successor.Hash[0] ^= 1
			}
			changed, err := pairedSupervisorDigest(other, client, key, locked)
			if err != nil || changed == approved || held.matchesApproval(changed, authority, false) {
				t.Fatal("accepted different supervisor input", err)
			}
			sign := func(context.Context, []byte) ([]byte, error) {
				t.Fatal("mismatch reached signer")
				return nil, ErrConflict
			}
			for _, attempt := range [][32]byte{changed, approved} {
				got, sig, err := held.answerApproved(nil, nil, authority, sign, attempt)
				if err != ErrConflict || got != (teardownproof.PairedRevalidation{}) || sig != nil || !held.used.Load() {
					t.Fatal("mismatch did not consume the opened issuer")
				}
			}
		})
	}
	held := open(t, teardownproof.QualifiedPreApply)
	wrong := authority
	wrong.Retained.Hash[0] ^= 1
	if held.matchesApproval(approved, wrong, false) || held.matchesApproval([32]byte{}, authority, false) {
		t.Fatal("accepted a different authority or absent approval")
	}
	if err := os.WriteFile(path+".next", record, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
	if held.matchesApproval(approved, authority, false) {
		t.Fatal("accepted replacement record with identical bytes")
	}
}
