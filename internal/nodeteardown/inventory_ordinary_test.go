package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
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
		"plan stable": 3, "plan wrong signature": 0, "plan wrong key": 0, "plan wrong commitment": 0, "plan wrong checkpoint": 0,
		"plan missing fetch": 0, "plan ambiguous": 0, "plan plain reply": 2, "plan replay": 2, "plan different graph": 1,
		"CP stable": 3, "CP replay second": 1, "CP replay final": 2, "CP changed approval": 2,
		"CP revoked": 2, "CP cancel": 1, "CP invalid signature": 0, "CP key alias": 0, "CP no witness": 0,
		"CP missing key": 0, "CP missing fetch": 0, "CP receipt": 0, "CP extended expiry": 0, "CP successor": 0,
		"CP execution key": 0, "CP same admin": 0, "CP changed actor": 1,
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
			var refreshKey string
			var refreshes int
			var initialAuthority teardownproof.Revalidation
			var checkPlan func(verifiedInventory)
			if strings.HasPrefix(name, "plan ") {
				review.revalidation, checkPlan = testAssignmentRefresh(t, name, a, c, signed, &walks)
				refreshKey = base64.RawURLEncoding.EncodeToString(review.revalidation.key)
				if name == "plan wrong checkpoint" {
					review.witness.checkpointSHA256 = FileSHA256([]byte("other"))
				}
			}
			if strings.HasPrefix(name, "CP ") {
				cp := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
				refreshKey = base64.RawURLEncoding.EncodeToString(cp.Public().(ed25519.PublicKey))
				e := teardownproof.Revalidation{
					Actor: a.Actor, SecondAdmin: "second", NodeID: a.NodeID, InstallPlanSHA256: a.InstallPlanSHA256, GenerationSHA256: l.AcceptedGenerationSHA256,
					Challenge: a.Challenge, ExportSHA256: a.ExportSHA256, ApprovalSHA256: FileSHA256([]byte("approval")),
					QualificationChallengeID: a.Qualification.QualificationChallengeID, QualificationReceiptSHA256: c.QualificationReceiptSHA256,
					Snapshot: a.Snapshot, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, InventoryKey: [32]byte(a.PublicKey), Successor: head,
				}
				initialAuthority = e
				var first []byte
				seen := map[[32]byte]bool{}
				v := &inventoryRevalidation{expected: e, key: cp.Public().(ed25519.PublicKey)}
				v.fetch = func(request context.Context, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
					if request != ctx || seen[nonce] || nonce == [32]byte{} || refreshes != walks || observes != walks+1 || len(challenges) != walks {
						t.Fatal("missing or reordered CP challenge")
					}
					seen[nonce] = true
					refreshes++
					reply := e
					switch {
					case name == "CP stable":
						// The callback may overwrite its original input buffers.
						v.key[0] ^= 1
						v.expected.Actor = "changed"
					case name == "CP replay second" && refreshes == 2, name == "CP replay final" && refreshes == 3:
						return reply, first, nil
					case name == "CP revoked" && refreshes == 3:
						return reply, nil, errInventoryPreview
					case name == "CP changed actor" && refreshes == 2:
						reply.Actor = "replacement"
					case name == "CP changed approval" && refreshes == 3:
						reply.ApprovalSHA256 = FileSHA256([]byte("replacement"))
					case name == "CP cancel" && refreshes == 2:
						cancel()
					case name == "CP invalid signature":
						return reply, []byte("bad"), nil
					}
					message, err := reply.Message(nonce)
					if err != nil {
						t.Fatal(err)
					}
					signature := ed25519.Sign(cp, message)
					if refreshes == 1 {
						first = signature
					}
					return reply, signature, nil
				}
				switch name {
				case "CP missing key":
					v.key = nil
				case "CP missing fetch":
					v.fetch = nil
				case "CP key alias":
					v.key = review.witness.key
				case "CP no witness":
					review.witness = nil
				case "CP execution key":
					a.Qualification.ExecutionPublicKey = refreshKey
				case "CP same admin":
					v.expected.SecondAdmin = e.Actor
				case "CP receipt":
					v.expected.QualificationReceiptSHA256 = a.InstallPlanSHA256
				case "CP extended expiry":
					v.expected.ExpiresAt++
				case "CP successor":
					v.expected.Successor.Anchor.Seq++
				}
				review.revalidation = v
			}
			var read ordinaryReader = func(c context.Context, keys inventoryWalkKeys) (ordinaryObservation, error) {
				walks++
				encode := base64.RawURLEncoding.EncodeToString
				if c != ctx || keys.revalidationKey != refreshKey || keys.inventoryQualification != a.Qualification || keys.witnessKey != encode(review.witness.key) || keys.inventoryKey != encode(a.PublicKey) || (walks == 3) != (rechecks == 1) {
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
			if refreshKey != "" && len(challenges) != walks {
				t.Fatal("CP refusal reached the witness")
			}
			if name == "CP stable" && (refreshes != 3 || got.assignmentAuthority != initialAuthority || base64.RawURLEncoding.EncodeToString(got.responseKey[:]) != refreshKey) {
				t.Fatal("incomplete initial authority review")
			}
			if checkPlan != nil {
				if wantWalks == 0 && reads != 0 {
					t.Fatal("invalid binding reached checkpoint reader")
				}
				checkPlan(got)
			}
			if name == "stable" || name == "CP stable" || name == "plan stable" {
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
