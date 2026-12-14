package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A deadline can pass before the context timer signals cancellation.
type delayedAssignmentTimer struct {
	context.Context
	deadline time.Time
}

func (c delayedAssignmentTimer) Deadline() (time.Time, bool) { return c.deadline, true }

func assignmentJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assignmentAuthorityFixture(t *testing.T) (teardownAssignmentAnchor, []audit.Row, teardownAssignmentRecords, teardownproof.Assignments) {
	t.Helper()
	encode := func(v any) []byte { return assignmentJSON(t, v) }
	c := snapshotCommandFixture()
	project, del := strings.Repeat("1", 32), strings.Repeat("2", 32)
	raw := encode(hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.OperationID, DeleteOperationID: del,
		CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("e", 64), DeletedAt: time.Unix(100, 0).UTC(), RuntimeStopped: true, DisksRemoved: true})
	receipt := sha256.Sum256(raw)
	records := teardownAssignmentRecords{Deletes: map[string][]byte{del: raw}, Commands: map[string][]byte{c.OperationID: encode(c)}}
	rows := []audit.Row{
		{Action: "machine.create", OperationID: c.OperationID, Outcome: "accepted", ActorKind: "user", ActorID: "operator", Details: []byte(`{"template_id":"template"}`)},
		{Action: "machine.delete", OperationID: del, Outcome: "accepted", ActorKind: "user", ActorID: "operator", Details: []byte("{}")},
		{Action: "machine.delete", OperationID: del, Outcome: "succeeded", ActorKind: "node", ActorID: c.NodeID, AuthnMethod: "node_mtls", NodeCertFingerprint: make([]byte, 32),
			Details: encode(map[string]string{"receipt_sha256": hex.EncodeToString(receipt[:])})},
	}
	prev := make([]byte, 32)
	for i := range rows {
		r := &rows[i]
		r.ProjectID, r.TargetKind, r.TargetID = project, "machine", c.MachineID
		r.Schema, r.Seq, r.EventID, r.PrevHash = audit.Schema, int64(i+1), fmt.Sprintf("%032x", i+1), prev
		r.OccurredAt = time.Unix(r.Seq, 0)
		r.RowHash = audit.Hash(*r, prev)
		prev = r.RowHash
	}
	head := teardownAssignmentAnchor{NodeID: c.NodeID, InstallPlanSHA256: strings.Repeat("e", 64), GenerationSHA256: c.NodeGeneration, Seq: 3, Hash: [32]byte(prev)}
	want := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: c.NodeID, InstallPlanSHA256: head.InstallPlanSHA256, GenerationSHA256: c.NodeGeneration,
		Owners: []teardownproof.Assignment{{OwnerOperationID: c.OperationID, ProjectID: project, MachineID: c.MachineID, HeadOperationID: c.OperationID, CommandSHA256: c.SHA256()}}}
	return head, rows, records, want
}

func TestTeardownAssignmentAuthority(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, foreign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	head, rows, records, want := assignmentAuthorityFixture(t)
	for _, late := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("deadline at read %d", late), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := delayedAssignmentTimer{t.Context(), time.Now().Add(time.Second)}
				if late == 0 {
					time.Sleep(time.Second)
				}
				calls := 0
				src := teardownAssignmentAuthority{Retained: head, Witness: public}
				src.Fetch = func(_ context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					calls++
					if calls == late {
						time.Sleep(time.Second)
					}
					msg := append([]byte(assignmentHeadDomain), nonce[:]...)
					return head, ed25519.Sign(key, append(msg, assignmentJSON(t, head)...)), nil
				}
				got, err := src.verify(ctx, rows, records)
				if err != ErrConflict || got != (verifiedAssignmentHead{}) || calls != late {
					t.Fatalf("late witness result %v, err %v, calls %d", got, err, calls)
				}
			})
		})
	}
	for _, name := range []string{"extended retained pin", "same pin", "wrong key", "invalid key", "other domain", "old challenge", "cached refresh", "changed key buffer",
		"lost authority", "canceled refresh", "new head", "fork on refresh", "other node", "other plan", "other generation", "older history", "fork before retained pin",
		"absent pin", "truncated rows", "rewritten row", "missing command", "missing authority"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pin := head
			pin.Seq, pin.Hash = 2, [32]byte(rows[1].RowHash)
			history := append([]audit.Row(nil), rows...)
			input := records
			src := teardownAssignmentAuthority{Retained: pin, Witness: bytes.Clone(public)}
			calls := 0
			var first [32]byte
			src.Fetch = func(_ context.Context, node string, challenge [32]byte) (teardownAssignmentAnchor, []byte, error) {
				calls++
				if node != head.NodeID || challenge == [32]byte{} || challenge == first || calls > 2 {
					t.Fatal("unexpected challenge")
				}
				tip, signer, domain := head, key, "shapebox/teardown-assignment-head/v1\x00"
				if calls == 1 {
					first = challenge
				}
				switch name {
				case "other domain":
					domain = "agents-cloud/audit-checkpoint/v1\x00"
				case "old challenge":
					challenge = [32]byte{}
				case "other node":
					tip.NodeID = "other"
				case "other plan":
					tip.InstallPlanSHA256 = strings.Repeat("a", 64)
				case "other generation":
					tip.GenerationSHA256 = strings.Repeat("b", 64)
				case "older history":
					tip.Seq, tip.Hash = 1, [32]byte(rows[0].RowHash)
				}
				if calls == 2 {
					switch name {
					case "cached refresh":
						challenge = first
					case "changed key buffer":
						copy(src.Witness, other)
						signer = foreign
					case "lost authority":
						return tip, nil, ErrConflict
					case "canceled refresh":
						cancel()
					case "new head":
						tip.Seq++
					case "fork on refresh":
						tip.Hash[0] ^= 1
					}
				}
				msg := append([]byte(domain), challenge[:]...)
				return tip, ed25519.Sign(signer, append(msg, assignmentJSON(t, tip)...)), nil
			}
			switch name {
			case "same pin":
				src.Retained = head
			case "wrong key":
				src.Witness = other
			case "invalid key":
				src.Witness = nil
			case "absent pin":
				src.Retained.Seq = 0
			case "fork before retained pin":
				src.Retained.Hash[0] ^= 1
			case "truncated rows":
				history = history[:2]
			case "rewritten row":
				history[0].ActorID = "other"
			case "missing command":
				input.Commands = nil
			case "missing authority":
				src.Fetch = nil
			}
			got, err := src.verify(ctx, history, input)
			if name == "same pin" || name == "extended retained pin" {
				if err != nil || calls != 2 || got.Anchor != head || got.AssignmentsSHA256 != want.SHA256() {
					t.Fatal("refused verified head", err)
				}
			} else if err != ErrConflict || got != (verifiedAssignmentHead{}) {
				t.Fatal("returned unauthenticated evidence", err)
			}
		})
	}
}
