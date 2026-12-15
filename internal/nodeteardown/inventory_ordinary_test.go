package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

// The independent assignment vector covers a plain create and a restart.
// The export and local receipt list are in reverse owner order.
func testOrdinaryReview(t *testing.T, claims inventoryClaims, authority inventoryAuthority, local inventoryObservation, key ed25519.PrivateKey) {
	set, fullHead := assignmenttest.Mixed()
	witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	for name, wantWalks := range map[string]int{
		"stable": 3, "paired export": 0, "missing witness": 0, "missing reader": 0, "changed project": 1,
		"paired history": 2, "warm owner": 1, "missing terminal": 2, "reordered": 2, "reader error": 2,
		"wrong generation": 2, "wrong qualification": 2, "changed stop": 3, "changed deletion": 3,
		"changed command": 3, "changed head": 3, "final checkpoint": 3, "failed recheck": 2,
	} {
		t.Run(name, func(t *testing.T) {
			marshal := func(v any) []byte {
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}

			c, a, l := claims, authority, local
			head := fullHead
			c.Machines = slices.Clone(c.Machines)
			l.Owners = slices.Clone(l.Owners)
			c.IssuedAt = time.Now().Unix()
			c.ExpiresAt = c.IssuedAt + 120
			switch name {
			case "warm owner":
				// Even a valid witness covering the remaining plain owner
				// cannot admit a manifest in the ordinary-only review.
				partial := set
				partial.Owners = set.Owners[:1]
				head.AssignmentsSHA256 = partial.SHA256()
				a.OrdinaryAssignments = head
			case "paired export":
				c.Paired = &inventoryPairedProofs{Version: 1}
			case "changed project":
				c.Machines[0].Evidence.Owner.ProjectID = FileSHA256([]byte("other project"))[:32]
				l.Owners[0] = c.Machines[0].Evidence
			}
			body := marshal(c)
			a.ExportSHA256 = FileSHA256(body)
			signed := inventoryExport{Body: body, Signature: ed25519.Sign(key, body)}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			checkpoint := marshal(head)
			reads, walks, rechecks, observes := 0, 0, 0, 0
			challenges := map[[32]byte]bool{}
			review := inventoryReview{
				observe: func(context.Context) (inventoryAuthority, error) { observes++; return a, nil },
				witness: &inventoryWitness{key: witness.Public().(ed25519.PublicKey), checkpointSHA256: FileSHA256(checkpoint),
					readCheckpoint: func(_ context.Context, b []byte) (int, error) {
						reads++
						return bytes.NewReader(checkpoint).ReadAt(b, 0)
					},
					fetch: func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
						if node != set.NodeID || challenges[nonce] || len(challenges) != walks {
							t.Fatal("unexpected challenge")
						}
						challenges[nonce] = true
						message := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
						return head.Anchor, ed25519.Sign(witness, append(message, marshal(head.Anchor)...)), nil
					}},
			}
			var read ordinaryReader = func(c context.Context, keys inventoryWalkKeys) (ordinaryObservation, error) {
				walks++
				encode := base64.RawURLEncoding.EncodeToString
				if c != ctx || keys.inventoryQualification != a.Qualification || keys.witnessKey != encode(review.witness.key) || keys.inventoryKey != encode(a.PublicKey) || (walks == 3) != (rechecks == 1) {
					t.Fatal("wrong review scope or order")
				}
				o := ordinaryObservation{NoPairedHistory: true, GenerationSHA256: set.GenerationSHA256, QualificationReceiptSHA256: claims.QualificationReceiptSHA256}
				for _, entry := range set.Owners {
					o.Terminals = append(o.Terminals, hostruntime.TeardownTerminal{
						OwnerOperationID: entry.OwnerOperationID, HeadOperationID: entry.HeadOperationID,
						OrdinaryCommandSHA256: entry.CommandSHA256,
						StopSHA256:            FileSHA256([]byte(entry.HeadOperationID + "-stop")),
						DeleteSHA256:          FileSHA256([]byte(entry.HeadOperationID + "-delete")),
					})
				}
				if walks == wantWalks {
					r := &o.Terminals[1]
					switch name {
					case "reader error":
						return o, errInventoryPreview
					case "wrong generation":
						o.GenerationSHA256 = a.InstallPlanSHA256
					case "wrong qualification":
						o.QualificationReceiptSHA256 = a.InstallPlanSHA256
					case "paired history":
						o.NoPairedHistory = false
					case "warm owner":
						entry := set.Owners[1]
						r.ProjectID, r.MachineID, r.NodeID, r.GenerationSHA256 = entry.ProjectID, entry.MachineID, set.NodeID, set.GenerationSHA256
						r.OrdinaryCommandSHA256 = ""
					case "missing terminal":
						o.Terminals = o.Terminals[:1]
					case "reordered":
						slices.Reverse(o.Terminals)
					case "changed stop":
						r.StopSHA256 = r.DeleteSHA256
					case "changed deletion":
						r.DeleteSHA256 = r.StopSHA256
					case "changed command":
						r.OrdinaryCommandSHA256 = o.Terminals[0].OrdinaryCommandSHA256
					case "changed head":
						r.HeadOperationID = r.OwnerOperationID
					case "final checkpoint":
						checkpoint[0] ^= 1
					}
				}
				return o, nil
			}
			if name == "missing witness" {
				review.witness = nil
			}
			if name == "missing reader" {
				read = nil
			}
			got, err := review.verifyOrdinary(ctx, signed, l, read, func() bool { rechecks++; return name != "failed recheck" })
			if walks != wantWalks {
				t.Fatalf("walks %d, want %d, error %v", walks, wantWalks, err)
			}
			if name == "stable" {
				if err != nil || !reflect.DeepEqual(got.signed, signed) || len(got.preview.Owners) != 2 ||
					got.preview.Owners[0] != l.Owners[1].Owner || got.checkpointSHA256 != FileSHA256(checkpoint) ||
					reads != 4 || observes != 3 || len(challenges) != 3 || rechecks != 1 {
					t.Fatal("incomplete ordinary review", err)
				}
			} else if err != errInventoryPreview || !reflect.DeepEqual(got, verifiedInventory{}) {
				t.Fatal("expected refusal without evidence")
			}
		})
	}
}
