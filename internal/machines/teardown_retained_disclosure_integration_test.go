//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

type retainedDisclosureFixture struct {
	pin        retainedDisclosurePin
	local      teardownproof.Installation
	review     teardownAssignmentReview
	approvals  [2][]byte
	enrollment [32]byte
	rows       []audit.Row
}

// The two installations share a synthetic DATA identity. Installer and
// teardown file digests are fixtures. Each disclosure has its own disposable
// database, redeemed ticket, ordinary machine lifecycle and signed handoff.
func completedDisclosureFixture(t *testing.T, name string, data [32]byte) retainedDisclosureFixture {
	t.Helper()
	hash := func(role string) [32]byte { return sha256.Sum256([]byte(name + "/" + role)) }
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	installation := teardownInstallationPins{
		PlanFile: hash("installer file"), Intent: hash("intent"), Complete: hash("completion"), DataIdentity: data,
	}
	f, _, pool := assignmentReaderFixture(t)
	node := newEnrolledTeardownNodeWithPins(t, t.Context(), f.Owner, func(string) (*enrolledDirectory, teardownInstallationPins, string) {
		return nil, installation, digest(hash("installer plan"))
	})
	record := completeEnrolledDisclosure(t, node, f.Schema, pool)
	record.pin.plan, record.pin.receipt = digest(hash("teardown plan")), digest(hash("teardown receipt"))
	return record
}

func completeEnrolledDisclosure(t *testing.T, node enrolledTeardownNode, schema string, pool *sql.DB) retainedDisclosureFixture {
	t.Helper()
	ctx := t.Context()
	scope, key := ordinaryEnrolledReview(t, node, schema)
	installation := node.installation
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	local := teardownproof.Installation{
		NodeID: node.pin.NodeID, PlanDigest: node.pin.InstallPlanSHA256, PlanFile: digest(installation.PlanFile),
		Intent: digest(installation.Intent), Complete: digest(installation.Complete), DataIdentity: installation.DataIdentity,
	}
	authority, tip, _ := testAssignmentAuthority(t, node.store.db, pool, ctx, scope)
	pins, approve := testExportApprovals(t, node.store.db, scope, tip)
	revision := func(context.Context) (teardownReviewScope, error) { return scope, nil }
	observe := func(ctx context.Context, s teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		e, err := node.store.teardownEvidence(ctx, s.Schema, s.Actor, s.NodeID, s.GenerationSHA256, s.QualificationChallengeID)
		return local, e, err
	}
	source := node.pin.installationSource(node.nodes, node.want, scope, revision, observe)
	sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
	handoff, err := node.store.reviewAndReleaseTeardownAssignments(ctx, NewStore(pool), authority, pins, source, sign, approve)
	if err != nil || handoff == nil {
		t.Fatal("assignment handoff", err)
	}
	tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, tip.Seq, tip.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	_, e, err := observe(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := node.pin.enrollmentDigest(ctx, node.nodes, node.want, scope, e)
	if err != nil || enrollment != scope.Installation.Enrollment {
		t.Fatal("enrollment changed after handoff", err)
	}
	return retainedDisclosureFixture{
		pin:   retainedDisclosurePin{export: pins, successor: handoff.successor.Anchor},
		local: local, review: handoff.revalidation.candidate, approvals: handoff.revalidation.approvals,
		enrollment: enrollment, rows: rows,
	}
}

func TestTeardownRetainedDisclosurePair(t *testing.T) {
	data := sha256.Sum256([]byte("shared synthetic DATA"))
	a := completedDisclosureFixture(t, "first", data)
	b := completedDisclosureFixture(t, "second", data)
	if a.enrollment == b.enrollment || a.local.DataIdentity != b.local.DataIdentity || a.pin.successor.Hash == b.pin.successor.Hash {
		t.Fatal("expected separate enrollments and disclosures for the same DATA identity")
	}
	for i := range a.approvals {
		if a.pin.export.Keys[i] == b.pin.export.Keys[i] || bytes.Equal(a.approvals[i], b.approvals[i]) {
			t.Fatal("expected distinct signed approvals")
		}
	}
	originals := [2]retainedDisclosureFixture{a, b}
	t.Run("custody", func(t *testing.T) {
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		key := [32]byte(public)
		pins := []retainedDisclosurePin{a.pin, b.pin}
		for _, tc := range []struct {
			name           string
			reads, fetches int
		}{
			{"stable", 2, 4},
			{"replay", 1, 2},
			{"reordered", 0, 1},
			{"changed_successor", 0, 1},
			{"final_refusal", 1, 2},
			{"final_cancel", 1, 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				// The custodian uses its own original ordered record, never
				// a list obtained from the disclosure reader or the caller.
				retained := []retainedDisclosurePin{a.pin, b.pin}
				switch tc.name {
				case "reordered":
					retained[0], retained[1] = retained[1], retained[0]
				case "changed_successor":
					// Even the other installation is bound on the first read.
					retained[1].successor.Hash[0] ^= 1
				}
				seen := make(map[[32]byte]bool)
				reads := 0
				var previous []byte
				fetch := func(step context.Context, nonce [32]byte) ([]byte, error) {
					if step.Err() != nil || nonce == [32]byte{} || seen[nonce] || reads != (len(seen)+1)/2 {
						t.Fatal("invalid custody challenge or ordering", reads, len(seen))
					}
					seen[nonce] = true
					message, err := retainedDisclosureMessage(retained, key, nonce)
					if err != nil {
						t.Fatal("invalid custodian fixture", err)
					}
					signature := ed25519.Sign(private, message)
					if len(seen) == 2 {
						switch tc.name {
						case "replay":
							return previous, nil
						case "final_refusal":
							return nil, ErrConflict
						case "final_cancel":
							cancel()
						}
					}
					previous = bytes.Clone(signature)
					return signature, nil
				}
				read := func(step context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
					if step.Err() != nil || index != reads || len(seen) != 2*reads+1 {
						t.Fatal("unexpected custody read", index, reads, len(seen))
					}
					reads++
					record := originals[index]
					return record.review, record.approvals, record.enrollment, record.rows, nil
				}
				check := retainedDisclosureReviewer(pins, read, retainedDisclosureCustody{key: key, fetch: fetch})
				if check == nil {
					t.Fatal("refused independent custody")
				}
				for i, entry := range originals {
					req := teardownproof.RetainedRequest{Index: i, Count: len(originals),
						PlanSHA256: entry.pin.plan, ReceiptSHA256: entry.pin.receipt, Installation: entry.local}
					if got := check(ctx, req); got != (tc.name == "stable") {
						t.Fatal("unexpected custody comparison", i, got)
					} else if !got {
						break
					}
				}
				if reads != tc.reads || len(seen) != tc.fetches || (ctx.Err() != nil) != (tc.name == "final_cancel") {
					t.Fatal("unexpected disclosure or challenge count", reads, len(seen), ctx.Err())
				}
			})
		}
		refuse := func(t *testing.T, input []retainedDisclosurePin, signer [32]byte) {
			t.Helper()
			read := func(context.Context, int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
				t.Fatal("invalid pins reached disclosure source")
				return teardownAssignmentReview{}, [2][]byte{}, [32]byte{}, nil, ErrConflict
			}
			fetch := func(context.Context, [32]byte) ([]byte, error) {
				t.Fatal("invalid pins reached custodian")
				return nil, ErrConflict
			}
			if retainedDisclosureReviewer(input, read, retainedDisclosureCustody{key: signer, fetch: fetch}) != nil {
				t.Fatal("accepted invalid disclosure pins or custodian")
			}
		}
		t.Run("malformed_successor", func(t *testing.T) {
			for _, change := range []func(*teardownAssignmentAnchor){
				func(s *teardownAssignmentAnchor) { s.Hash = [32]byte{} },
				func(s *teardownAssignmentAnchor) { s.Seq++ },
				func(s *teardownAssignmentAnchor) { s.NodeID = a.pin.successor.NodeID },
			} {
				bad := []retainedDisclosurePin{a.pin, b.pin}
				change(&bad[1].successor)
				refuse(t, bad, key)
			}
		})
		t.Run("role_alias", func(t *testing.T) {
			for _, pin := range pins {
				for _, alias := range [][32]byte{pin.export.Scope.Key, pin.export.Keys[0], pin.export.Keys[1]} {
					refuse(t, pins, alias)
				}
			}
		})
	})
	for _, name := range []string{"originals", "swapped records", "swapped approvals", "swapped enrollment", "swapped history", "swapped requests"} {
		t.Run(name, func(t *testing.T) {
			var reads [2]int
			read := func(ctx context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
				if ctx.Err() != nil || index < 0 || index >= len(originals) {
					t.Fatal("unexpected disclosure read")
				}
				reads[index]++
				record, other := originals[index], originals[1-index]
				switch name {
				case "swapped records":
					record = other
				case "swapped approvals":
					record.approvals = other.approvals
				case "swapped enrollment":
					record.enrollment = other.enrollment
				case "swapped history":
					record.rows = other.rows
				}
				return record.review, record.approvals, record.enrollment, record.rows, nil
			}
			check := fixtureDisclosureReviewer(t, []retainedDisclosurePin{a.pin, b.pin}, read)
			if check == nil {
				t.Fatal("refused independent disclosure pins")
			}
			for i, entry := range originals {
				if name == "swapped requests" {
					entry = originals[1-i]
				}
				req := teardownproof.RetainedRequest{Index: i, Count: len(originals),
					PlanSHA256: entry.pin.plan, ReceiptSHA256: entry.pin.receipt, Installation: entry.local}
				if got := check(t.Context(), req); got != (name == "originals") {
					t.Fatalf("position %d accepted=%v", i, got)
				}
			}
			want := [2]int{1, 1}
			if name == "swapped requests" {
				want = [2]int{}
			}
			if reads != want {
				t.Fatal("unexpected reads by position", reads)
			}
		})
	}
}

// The isolated child owns both fixture journals. The parent keeps the
// separately authorized SQL disclosures and never sends them to the child.
func TestTeardownEnrolledRetainedPair(t *testing.T) {
	child := jointInventoryChild(t)
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	send, receive, finish := openJointFixture(t, child, "TestTeardownRetainedPairChild", public, "retained-pair")
	var records [2]retainedDisclosureFixture
	var baseline [2]teardownproof.RetainedRequest
	for i := range records {
		f, _, pool := assignmentReaderFixture(t)
		var original teardownproof.Installation
		node := newEnrolledTeardownNodeWithPins(t, t.Context(), f.Owner, func(nodeID string) (*enrolledDirectory, teardownInstallationPins, string) {
			send(nodeID)
			receive(&original)
			return nil, jointInstallationPins(t, original, nodeID), original.PlanDigest
		})
		record := completeEnrolledDisclosure(t, node, f.Schema, pool)
		if record.local != original {
			t.Fatal("installation changed during SQL disclosure", i)
		}
		send(true)
		// The child supplies the verified digests after original observation.
		// No request during the later locked review can change these pins.
		receive(&baseline[i])
		pin := baseline[i]
		if pin.Index != i || pin.Count != len(records) || pin.Installation != original {
			t.Fatal("wrong original fixture position or installation", i)
		}
		record.pin.plan, record.pin.receipt = pin.PlanSHA256, pin.ReceiptSHA256
		records[i] = record
	}
	if records[0].pin.successor.Hash == records[1].pin.successor.Hash {
		t.Fatal("expected independent audit histories")
	}
	pins := []retainedDisclosurePin{records[0].pin, records[1].pin}
	// The three locked traversals exercise full success, refusal at the
	// second position and immediate refusal at the first position. Swap
	// only the SQL history so the remaining evidence still matches.
	for _, refuseAt := range []int{-1, 1, 0} {
		reads := 0
		check := fixtureDisclosureReviewer(t, pins, func(ctx context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
			if ctx.Err() != nil || index != reads || index >= len(records) {
				t.Fatal("unexpected disclosure read", index, reads)
			}
			reads++
			record := records[index]
			if index == refuseAt {
				record.rows = records[1-index].rows
			}
			return record.review, record.approvals, record.enrollment, record.rows, nil
		})
		if check == nil {
			t.Fatal("invalid original disclosure pins")
		}
		for i, expected := range baseline {
			var request teardownproof.RetainedRequest
			receive(&request)
			if request != expected {
				t.Fatal("locked request differs from original", i)
			}
			accepted := check(t.Context(), request)
			if accepted != (i != refuseAt) || reads != i+1 {
				t.Fatalf("refuseAt=%d index=%d accepted=%v reads=%d", refuseAt, i, accepted, reads)
			}
			send(accepted)
			if !accepted {
				break
			}
		}
	}
	finish()
}
