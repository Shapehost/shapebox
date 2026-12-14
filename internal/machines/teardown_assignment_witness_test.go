package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestTeardownAssignmentWitness(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"stable", "same pin", "reuse buffers", "wrong node", "zero nonce", "missing deadline", "missing key",
		"inventory key", "execution key", "invalid pin", "rewritten prefix", "other installation", "other generation",
		"older tip", "wrong tip hash", "truncated chain", "corrupt row", "unavailable", "sign failure", "signed other bytes",
		"new tip", "lost history", "late first read", "late signature", "late refresh", "cancel during signing",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				var ctx context.Context = delayedAssignmentTimer{base, time.Now().Add(time.Second)}
				node, nonce := "node", [32]byte{1}
				var rows []audit.Row
				prev := make([]byte, 32)
				for i := 1; i <= 3; i++ {
					r := audit.Row{Schema: audit.Schema, Seq: int64(i), EventID: fmt.Sprintf("%032x", i),
						OccurredAt: time.Unix(int64(i), 0).UTC(), ActorKind: "user", ActorID: "admin",
						Action: "node.revoke", TargetKind: "node", TargetID: "other", Outcome: "succeeded",
						PrevHash: prev, Details: []byte(`{"previous_state":"Validating"}`)}
					r.RowHash = audit.Hash(r, prev)
					prev = r.RowHash
					rows = append(rows, r)
				}
				pin := teardownAssignmentAnchor{NodeID: node, InstallPlanSHA256: strings.Repeat("a", 64),
					GenerationSHA256: strings.Repeat("b", 64), Seq: 1, Hash: [32]byte(rows[0].RowHash)}
				tip := pin
				tip.Seq, tip.Hash = 2, [32]byte(rows[1].RowHash)
				w := teardownAssignmentWitness{retained: pin, witness: [32]byte(public), inventory: [32]byte{1}, execution: [32]byte{2}}
				reads, signs := 0, 0
				var signature []byte
				w.observe = func(c context.Context) (teardownAssignmentAnchor, []audit.Row, error) {
					reads++
					if c != ctx {
						t.Fatal("wrong context")
					}
					current, history := tip, rows[:2]
					switch name {
					case "other installation":
						current.InstallPlanSHA256 = strings.Repeat("c", 64)
					case "other generation":
						current.GenerationSHA256 = strings.Repeat("d", 64)
					case "older tip":
						current, history = pin, rows[:1]
					case "wrong tip hash":
						current.Hash[0] ^= 1
					case "truncated chain":
						history = rows[:1]
					case "corrupt row":
						history[1].ActorID = "other"
					case "unavailable":
						return current, history, ErrConflict
					case "late first read":
						time.Sleep(time.Second)
					}
					if reads == 2 {
						switch name {
						case "reuse buffers":
							clear(signature)
						case "new tip":
							current.Seq, current.Hash, history = 3, [32]byte(rows[2].RowHash), rows
						case "lost history":
							history[0].ActorID = "other"
						case "late refresh":
							time.Sleep(time.Second)
						}
					}
					return current, history, nil
				}
				w.sign = func(c context.Context, message []byte) ([]byte, error) {
					signs++
					if c != ctx || reads != 1 || signs != 1 {
						t.Fatal("unexpected signing request")
					}
					switch name {
					case "sign failure":
						return nil, ErrConflict
					case "signed other bytes":
						message[0] ^= 1
					case "late signature":
						time.Sleep(time.Second)
					case "cancel during signing":
						cancel()
					}
					signature = ed25519.Sign(key, message)
					clear(message)
					return signature, nil
				}
				wantReads, wantSigns := 0, 0
				switch name {
				case "stable", "same pin", "reuse buffers":
					if name == "same pin" {
						w.retained = tip
					}
					reviewer := teardownAssignmentAuthority{Retained: w.retained, Witness: bytes.Clone(public), Fetch: w.reply}
					got, err := reviewer.current(ctx)
					if err != nil || got != tip || reads != 2 || signs != 1 {
						t.Fatal("reviewer refused stable reply", err)
					}
					return
				case "wrong node":
					node = "other"
				case "zero nonce":
					nonce = [32]byte{}
				case "missing deadline":
					ctx = base
				case "missing key":
					w.witness = [32]byte{}
				case "inventory key":
					w.inventory = w.witness
				case "execution key":
					w.execution = w.witness
				case "invalid pin":
					w.retained.Seq = 0
				case "rewritten prefix":
					w.retained.Hash[0] ^= 1
					wantReads = 1
				case "older tip":
					w.retained = tip
					wantReads = 1
				case "new tip", "lost history", "late refresh":
					wantReads, wantSigns = 2, 1
				case "sign failure", "signed other bytes", "late signature", "cancel during signing":
					wantReads, wantSigns = 1, 1
				default:
					wantReads = 1
				}
				got, sig, err := w.reply(ctx, node, nonce)
				if err != ErrConflict || got != (teardownAssignmentAnchor{}) || sig != nil || reads != wantReads || signs != wantSigns {
					t.Fatalf("want empty refusal, reads %d signs %d, got %d %d err %v", wantReads, wantSigns, reads, signs, err)
				}
			})
		})
	}
}

func TestAssignmentWitnessChainLimit(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const limit = audit.MaxAssignmentRows
	rows := make([]audit.Row, limit+1)
	prev := make([]byte, 32)
	for j := range rows {
		n := int64(j + 1)
		row := audit.Row{Schema: audit.Schema, Seq: n, EventID: fmt.Sprintf("%032x", n), OccurredAt: time.Unix(n, 0).UTC(), ActorKind: "user", ActorID: "admin", Action: "node.revoke", TargetKind: "node", TargetID: "other", Outcome: "succeeded", PrevHash: prev, Details: []byte(`{"previous_state":"Validating"}`)}
		row.RowHash = audit.Hash(row, prev)
		rows[j], prev = row, row.RowHash
	}
	pin := teardownAssignmentAnchor{NodeID: "node", InstallPlanSHA256: strings.Repeat("a", 64), GenerationSHA256: strings.Repeat("b", 64), Seq: 1, Hash: [32]byte(rows[0].RowHash)}
	for _, count := range []int{limit, limit + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			tip := pin
			tip.Seq, tip.Hash = int64(count), [32]byte(rows[count-1].RowHash)
			if tip.WithinReviewLimit() != (count == limit) {
				t.Fatal("node and database history bounds differ")
			}
			signs := 0
			w := teardownAssignmentWitness{retained: pin, witness: [32]byte(public), inventory: [32]byte{1}, execution: [32]byte{2},
				observe: func(context.Context) (teardownAssignmentAnchor, []audit.Row, error) { return tip, rows[:count], nil },
				sign:    func(_ context.Context, b []byte) ([]byte, error) { signs++; return ed25519.Sign(key, b), nil }}
			got, sig, err := w.reply(ctx, pin.NodeID, [32]byte{1})
			if count == limit {
				if err != nil || got != tip || signs != 1 || len(sig) != ed25519.SignatureSize {
					t.Fatal("valid boundary refused", err, signs)
				}
			} else if err == nil || got != (teardownAssignmentAnchor{}) || sig != nil || signs != 0 {
				t.Fatal("oversized history reached signing", signs)
			}
		})
	}
}
