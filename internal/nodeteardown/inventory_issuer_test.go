package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

func TestInventoryIssuerPreview(t *testing.T) {
	raw, err := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Registration hostruntime.RecoveryRootRegistration
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	g := golden.Registration.OldGeneration
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	now := time.Unix(1900000000, 0)
	digest := func(s string) string { return FileSHA256([]byte(s)) }
	id := func(s string) string { return digest(s)[:32] }
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	evidence := func(owner, project, head string) inventoryOwnerEvidence {
		return inventoryOwnerEvidence{
			Owner:           hostruntime.RecoveryOwnerClaim{OwnerOperationID: id(owner), MachineID: id(owner + "-machine"), ProjectID: id(project)},
			HeadOperationID: id(head), GenerationSHA256: g.SHA256(), StopSHA256: digest(head + "-stop"), DeleteSHA256: digest(head + "-delete"),
		}
	}
	type fixture struct {
		c inventoryClaims
		a inventoryAuthority
		l inventoryObservation
		d Decision
	}
	setup := func() fixture {
		c := inventoryClaims{
			Kind: inventoryExportKind, Actor: "admin", NodeID: "node", InstallPlanSHA256: digest("plan"),
			QualificationChallengeID: id("qualification"), QualificationReceiptSHA256: digest("qualified"),
			Challenge: digest("challenge"), Snapshot: 7, IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 300, Generation: g,
		}
		for _, e := range []inventoryOwnerEvidence{evidence("fork", "second", "fork"), evidence("create", "first", "resume")} {
			c.Machines = append(c.Machines, inventoryMachine{NodeID: "node", InstallPlanSHA256: digest("plan"), Deleted: true, ReservationReleased: true, Evidence: e})
		}
		a := inventoryAuthority{Qualification: inventoryQualification{QualificationChallengeID: id("qualification"), ExecutionPublicKey: strings.Repeat("A", 42) + "E"}, PublicKey: key.Public().(ed25519.PublicKey), Actor: "admin", PlatformAdmin: true, NodeID: "node", InstallPlanSHA256: digest("plan"), Challenge: digest("challenge"), Snapshot: 7}
		l := inventoryObservation{NodeID: "node", Hostname: "host", MachineIDHash: g.MachineIDHash, InstallPlanSHA256: digest("plan"), AcceptedGenerationSHA256: g.SHA256(),
			Owners: []inventoryOwnerEvidence{evidence("create", "first", "resume"), evidence("fork", "second", "fork")}}
		d := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "host", MachineIDHash: g.MachineIDHash, InstallPlanDigest: digest("plan"),
			Enrollment: EnrollmentEnrolled, NodeID: "node", WorkloadTeardown: WorkloadTeardownCompleted, Reason: "drill", DecidedBy: "reviewer", Reference: "test"}
		return fixture{c, a, l, d}
	}
	sign := func(f *fixture, body []byte) inventoryExport {
		f.l.Decision = encode(f.d)
		f.a.ExportSHA256 = FileSHA256(body)
		return inventoryExport{Body: body, Signature: ed25519.Sign(key, body)}
	}
	f := setup()
	signed := sign(&f, encode(f.c))
	got, err := composeInventoryPreview(signed, f.a, f.l, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []hostruntime.RecoveryOwnerClaim{f.l.Owners[0].Owner, f.l.Owners[1].Owner}
	if want[0].OwnerOperationID > want[1].OwnerOperationID {
		want[0], want[1] = want[1], want[0]
	}
	if got.Version != 2 || got.GenerationWorkspaceRole != hostruntime.RecoveryQualificationLane || got.OldGeneration.SHA256() != g.SHA256() ||
		got.NodeID != f.a.NodeID || got.InstallPlanSHA256 != f.a.InstallPlanSHA256 ||
		got.ExportSHA256 != f.a.ExportSHA256 || !reflect.DeepEqual(got.Owners, want) {
		t.Fatal("incorrect preview")
	}

	refuse := func(t *testing.T, f fixture, signed inventoryExport) {
		t.Helper()
		got, err := composeInventoryPreview(signed, f.a, f.l, now)
		if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryPreview{}) {
			t.Fatal("expected refusal without claims")
		}
	}
	t.Run("assignment head without paired reader", func(t *testing.T) {
		f := setup()
		_, f.a.OrdinaryAssignments = assignmenttest.Mixed()
		signed := sign(&f, encode(f.c))
		refuse(t, f, signed)
	})
	t.Run("paired comparison", func(t *testing.T) {
		source := evidence("source", "second", "source")
		fork := evidence("fork", "second", "fork")
		pair := inventorySnapshotProof{
			Binding:       hostruntime.RecoverySnapshotBinding{SnapshotID: id("snapshot"), ProjectID: source.Owner.ProjectID, SourceMachineID: source.Owner.MachineID, ManifestSHA256: digest("manifest"), State: hostruntime.RecoverySnapshotDeleted, DiskMiB: 64},
			CaptureSHA256: digest("capture"), DeleteSHA256: digest("delete"),
		}
		restore := hostruntime.RecoveryRestoreBinding{OperationID: fork.Owner.OwnerOperationID, SnapshotID: pair.Binding.SnapshotID, ManifestSHA256: pair.Binding.ManifestSHA256, CommandSHA256: digest("command"), SpecSHA256: digest("spec")}

		t.Run("authority during locked read", func(t *testing.T) {
			set, head := assignmenttest.Mixed()
			// Reverse the assignment order in the signed export and include
			// journal-covered owners, which must stay outside the digest.
			observations := func(v inventoryPreview, owners []inventoryOwnerEvidence) []hostruntime.TeardownTerminal {
				var local []hostruntime.TeardownTerminal
				for _, owner := range v.Owners {
					record := hostruntime.TeardownTerminal{OwnerOperationID: owner.OwnerOperationID}
					for _, e := range owners {
						if e.Owner.OwnerOperationID == owner.OwnerOperationID {
							record.HeadOperationID = e.HeadOperationID
						}
					}
					for _, entry := range set.Owners {
						if entry.OwnerOperationID == owner.OwnerOperationID {
							record.OrdinaryCommandSHA256 = entry.CommandSHA256
						}
					}
					local = append(local, record)
				}
				return local
			}
			mixed := func() fixture {
				f := setup()
				f.c.Paired = &inventoryPairedProofs{Version: 1, Snapshots: []inventorySnapshotProof{pair}, Restores: []hostruntime.RecoveryRestoreBinding{restore}}
				f.a.OrdinaryAssignments = head
				f.l.Owners = []inventoryOwnerEvidence{fork, source}
				for i := len(set.Owners) - 1; i >= 0; i-- {
					entry := set.Owners[i]
					f.l.Owners = append(f.l.Owners, inventoryOwnerEvidence{
						Owner:           hostruntime.RecoveryOwnerClaim{OwnerOperationID: entry.OwnerOperationID, ProjectID: entry.ProjectID, MachineID: entry.MachineID},
						HeadOperationID: entry.HeadOperationID, GenerationSHA256: g.SHA256(),
						StopSHA256: digest(entry.HeadOperationID + "-stop"), DeleteSHA256: digest(entry.HeadOperationID + "-delete"),
					})
				}
				f.c.Machines = nil
				for _, e := range f.l.Owners {
					f.c.Machines = append(f.c.Machines, inventoryMachine{NodeID: f.a.NodeID, InstallPlanSHA256: f.a.InstallPlanSHA256, Deleted: true, ReservationReleased: true, Evidence: e})
				}
				return f
			}

			t.Run("ordinary only", func(t *testing.T) {
				f := mixed()
				f.c.Paired = nil
				f.c.Machines = f.c.Machines[2:]
				f.l.Owners = f.l.Owners[2:]
				f.l.Decision = encode(f.d)
				testOrdinaryReview(t, f.c, f.a, f.l, key)
			})

			t.Run("one use", func(t *testing.T) {
				f := mixed()
				signed := sign(&f, encode(f.c))
				witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
				testOneUseInventory(t, f.a, signed, f.l, witness.Public().(ed25519.PublicKey), now)
			})

			for _, name := range []string{
				"plan stable", "plan plain reply", "stable", "replayed final challenge", "late final challenge", "changed final scope", "journal hold during second walk",
				"missing checkpoint", "wrong checkpoint pin", "different assignment digest", "different audit tip",
				"replace checkpoint during refresh", "replace checkpoint after walks", "late checkpoint", "changed decision during checkpoint",
				"journal only", "shared key journal", "shared key witnessed", "no witness", "stale refresh", "deadline after export", "oversized review window", "late local recheck",
				"replace initial receipt", "replace initial decision", "replace checkpoint on last walk", "change receipt on final checkpoint",
			} {
				t.Run("locked review "+name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						f := mixed()
						f.c.IssuedAt = time.Now().Unix()
						f.c.ExpiresAt = f.c.IssuedAt + 60
						reads, challenges, observationsMade := 0, 0, 0
						witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
						retained := head
						switch name {
						case "different assignment digest":
							retained.AssignmentsSHA256 = digest("other")
						case "different audit tip":
							retained.Anchor.Seq++
						}
						checkpoint := encode(retained)
						checkpointReads := 0
						w := inventoryWitness{checkpointSHA256: FileSHA256(checkpoint), key: witness.Public().(ed25519.PublicKey)}
						w.readCheckpoint = func(ctx context.Context, buf []byte) (int, error) {
							checkpointReads++
							if name == "stable" && checkpointReads == 1 {
								// Only the pinned copy may reach subsequent walks.
								clear(w.key)
								w.checkpointSHA256 = digest("reused")
							}
							if _, ok := ctx.Deadline(); !ok {
								t.Fatal("unbounded checkpoint read")
							}
							if name == "replace checkpoint during refresh" && checkpointReads == 2 || name == "replace checkpoint after walks" && checkpointReads == 3 {
								checkpoint[0] ^= 1
							}
							if checkpointReads == 4 && name == "change receipt on final checkpoint" {
								f.l.Owners[0].StopSHA256 = digest("changed")
							}
							if name == "late checkpoint" {
								time.Sleep(30 * time.Second)
							}
							if name == "changed decision during checkpoint" {
								f.l.Decision[0] = '!'
							}
							return bytes.NewReader(checkpoint).ReadAt(buf, 0)
						}
						if name == "missing checkpoint" {
							w.readCheckpoint = nil
						}
						if name == "wrong checkpoint pin" {
							w.checkpointSHA256 = digest("wrong file")
						}
						var first [32]byte
						w.fetch = func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
							if node != head.Anchor.NodeID || challenges != reads || first == nonce {
								t.Fatal("expected a fresh witness challenge at each walk boundary")
							}
							challenges++
							if name == "replace initial decision" && challenges == 1 {
								copy(f.l.Decision, encode(f.d))
							}
							if challenges == 1 {
								first = nonce
							} else if name == "stale refresh" || name == "replayed final challenge" && challenges == 3 {
								nonce = first
							}
							if name == "late final challenge" && challenges == 3 {
								time.Sleep(30 * time.Second)
							}
							msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
							return head.Anchor, ed25519.Sign(witness, append(msg, encode(head.Anchor)...)), nil
						}
						review := inventoryReview{witness: &w, observe: func(context.Context) (inventoryAuthority, error) {
							observationsMade++
							if name == "replace initial receipt" && observationsMade == 1 {
								f.l.Owners[0] = f.c.Machines[0].Evidence
							}
							return f.a, nil
						}}
						window := 30 * time.Second
						switch name {
						case "journal only", "journal hold during second walk", "shared key journal":
							f.l.Owners = f.l.Owners[:2]
							f.c.Machines = f.c.Machines[:2]
							f.a.OrdinaryAssignments = teardownproof.AssignmentHead{}
							review.witness = nil
						case "no witness":
							review.witness = nil
						case "oversized review window":
							window = 6 * time.Minute
							f.c.ExpiresAt = f.c.IssuedAt + 360
						case "deadline after export":
							window = 61 * time.Second
						}
						if name == "shared key witnessed" || name == "shared key journal" {
							f.a.Qualification.ExecutionPublicKey = base64.RawURLEncoding.EncodeToString(f.a.PublicKey)
						}
						signed := sign(&f, encode(f.c))
						switch name {
						case "replace initial receipt":
							f.l.Owners[0].DeleteSHA256 = digest("wrong deletion")
						case "replace initial decision":
							f.l.Decision[0] = '!'
						}
						var checkPlan func(verifiedInventory)
						if strings.HasPrefix(name, "plan ") {
							review.revalidation, checkPlan = testAssignmentRefresh(t, name, f.a, f.c, signed, &reads)
						}
						ctx := witnessPendingCancellation{t.Context(), time.Now().Add(window)}
						got, err := review.verify(ctx, signed, f.l, func(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, keys inventoryWalkKeys, pin string) (inventoryPairedIndex, bool) {
							expectedWitness := ""
							if review.witness != nil {
								expectedWitness = base64.RawURLEncoding.EncodeToString(witness.Public().(ed25519.PublicKey))
							}
							if keys.inventoryKey != base64.RawURLEncoding.EncodeToString(f.a.PublicKey) || keys.witnessKey != expectedWitness {
								t.Fatal("wrong review keys supplied to local walk")
							}
							reads++
							if reads == 3 && name == "replace checkpoint on last walk" {
								checkpoint[0] ^= 1
							}
							if reads == 2 && (name == "changed final scope" || name == "journal hold during second walk") {
								f.a.Snapshot++
							}
							if !pairedAssignmentsMatch(v, journal, observations(v, f.l.Owners), pin) {
								t.Fatal("assignment mismatch")
							}
							return pairedIndex(*f.c.Paired, v.Owners)
						}, func() bool {
							if name == "late local recheck" {
								time.Sleep(window)
							}
							return true
						})
						if checkPlan != nil {
							checkPlan(got)
						}
						wantReads, wantChallenges, wantObservations := 2, 2, 2
						switch name {
						case "plan plain reply":
							wantObservations = 3
						case "plan stable", "stable", "replace checkpoint on last walk", "change receipt on final checkpoint":
							wantReads, wantChallenges, wantObservations = 3, 3, 3
						case "replayed final challenge", "late final challenge", "changed final scope", "late local recheck":
							wantChallenges, wantObservations = 3, 3
						case "missing checkpoint", "wrong checkpoint pin", "late checkpoint":
							wantReads, wantChallenges, wantObservations = 0, 0, 0
						case "different audit tip", "different assignment digest", "shared key witnessed", "shared key journal":
							wantReads, wantChallenges, wantObservations = 0, 0, 1
						case "replace checkpoint during refresh":
							wantReads, wantChallenges, wantObservations = 1, 1, 1
						case "changed decision during checkpoint", "replace initial receipt", "replace initial decision":
							wantReads, wantChallenges, wantObservations = 0, 1, 1
						case "journal only":
							wantReads, wantChallenges, wantObservations = 3, 0, 3
						case "journal hold during second walk":
							wantChallenges, wantObservations = 0, 3
						case "no witness":
							wantReads, wantChallenges, wantObservations = 0, 0, 1
						case "stale refresh":
							wantReads = 1
						case "oversized review window", "deadline after export":
							wantReads, wantChallenges, wantObservations = 0, 0, 0
						}
						if reads == 3 && review.witness != nil && checkpointReads != 4 || name == "replace checkpoint after walks" && checkpointReads != 3 || name == "journal only" && checkpointReads != 0 {
							t.Fatal("checkpoint reads", checkpointReads)
						}
						if reads != wantReads || challenges != wantChallenges || observationsMade != wantObservations {
							t.Fatalf("walks %d, challenges %d, observations %d, err %v", reads, challenges, observationsMade, err)
						}
						if name == "stable" || name == "journal only" || name == "plan stable" {
							expectedCheckpoint := ""
							if review.witness != nil {
								expectedCheckpoint = FileSHA256(checkpoint)
							}
							if err != nil || len(got.preview.Owners) != len(f.l.Owners) || got.checkpointSHA256 != expectedCheckpoint || !reflect.DeepEqual(got.signed, signed) {
								t.Fatal("wrong retained review", err)
							}
						} else if err != errInventoryPreview || !reflect.DeepEqual(got, verifiedInventory{}) {
							t.Fatal("wanted refusal without signed evidence")
						}
					})
				})
			}

			for _, name := range []string{"wrong project", "wrong head", "wrong node", "wrong generation", "wrong plan", "missing tip", "missing hash", "missing assignments", "no independent head"} {
				t.Run(name, func(t *testing.T) {
					f := mixed()
					h := &f.a.OrdinaryAssignments
					// Even a re-signed export matching the local owner claim
					// must agree with the independent assignment history.
					switch name {
					case "wrong project":
						f.l.Owners[2].Owner.ProjectID = id("wrong")
					case "wrong head":
						f.l.Owners[2].HeadOperationID = f.l.Owners[2].Owner.OwnerOperationID
					case "wrong node":
						h.Anchor.NodeID = "other"
					case "wrong generation":
						h.Anchor.GenerationSHA256 = digest("other")
					case "wrong plan":
						h.Anchor.InstallPlanSHA256 = digest("other")
					case "missing tip":
						h.Anchor.Seq = 0
					case "missing hash":
						h.Anchor.Hash = [32]byte{}
					case "no independent head":
						f.a.OrdinaryAssignments = teardownproof.AssignmentHead{}
					case "missing assignments":
						h.AssignmentsSHA256 = ""
					}
					f.c.Machines[2].Evidence = f.l.Owners[2]
					s := sign(&f, encode(f.c))
					reads := 0
					got, err := verifyInventoryPreview(s, func() (inventoryAuthority, error) { return f.a, nil }, f.l, func() time.Time { return now }, func(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, _ inventoryWalkKeys, pin string) (inventoryPairedIndex, bool) {
						reads++
						local := observations(v, f.l.Owners)
						if pairedAssignmentsMatch(v, journal, local, pin) {
							t.Fatal("wrong assignment accepted")
						}
						return inventoryPairedIndex{}, false
					}, func() bool { return true }, nil)
					expectedReads := 0
					if name == "wrong project" || name == "wrong head" || name == "no independent head" {
						expectedReads = 1
					}
					if reads != expectedReads || err != errInventoryPreview || !reflect.DeepEqual(got, inventoryPreview{}) {
						t.Fatal("incorrect assignment refusal", reads, err)
					}
				})
			}
			for name, change := range map[string]func(*inventoryAuthority){
				"changed assignments":             func(a *inventoryAuthority) { a.OrdinaryAssignments.AssignmentsSHA256 = digest("other") },
				"advanced audit sequence":         func(a *inventoryAuthority) { a.OrdinaryAssignments.Anchor.Seq++ },
				"replaced audit hash":             func(a *inventoryAuthority) { a.OrdinaryAssignments.Anchor.Hash[0] ^= 1 },
				"changed qualification":           func(a *inventoryAuthority) { a.Qualification.QualificationChallengeID = id("new") },
				"changed verifier":                func(a *inventoryAuthority) { a.Qualification.ExecutionPublicKey = strings.Repeat("A", 42) + "I" },
				"unchanged":                       func(*inventoryAuthority) {},
				"changed during refresh":          func(*inventoryAuthority) {},
				"owner changed during refresh":    func(*inventoryAuthority) {},
				"decision changed during recheck": func(*inventoryAuthority) {},
				"new head during refresh":         func(*inventoryAuthority) {},
				"lost snapshot during refresh":    func(*inventoryAuthority) {},
				"lost fork during refresh":        func(*inventoryAuthority) {},
				"unreadable after refresh":        func(*inventoryAuthority) {},
				"lost snapshot on last reply":     func(*inventoryAuthority) {},
				"lost fork during recheck":        func(*inventoryAuthority) {},
				"expired after last walk":         func(*inventoryAuthority) {},
				"expired during recheck":          func(*inventoryAuthority) {},
				"lost admin":                      func(a *inventoryAuthority) { a.PlatformAdmin = false },
				"disabled":                        func(a *inventoryAuthority) { a.Disabled = true },
				"new review":                      func(a *inventoryAuthority) { a.Challenge = digest("next") },
				"new hold":                        func(a *inventoryAuthority) { a.Snapshot++ },
				"new actor":                       func(a *inventoryAuthority) { a.Actor = "other" },
				"new node":                        func(a *inventoryAuthority) { a.NodeID = "other" },
				"new install":                     func(a *inventoryAuthority) { a.InstallPlanSHA256 = digest("other") },
				"new export":                      func(a *inventoryAuthority) { a.ExportSHA256 = digest("other") },
				"rotated key buffer":              func(a *inventoryAuthority) { a.PublicKey[0] ^= 1 },
				"unavailable":                     func(*inventoryAuthority) {},
				"expired after first walk":        func(*inventoryAuthority) {},
				"expired after refresh":           func(*inventoryAuthority) {},
				"expired after final challenge":   func(*inventoryAuthority) {},
				"clock rollback":                  func(*inventoryAuthority) {},
				"rollback after second walk":      func(*inventoryAuthority) {},
			} {
				t.Run(name, func(t *testing.T) {
					f := mixed()
					s := sign(&f, encode(f.c))
					calls, reads := 0, 0
					stable, checked := true, false
					authority := func() (inventoryAuthority, error) {
						calls++
						if calls == 3 && name == "lost snapshot on last reply" {
							f.c.Paired.Snapshots = nil
						}
						if calls == 2 && name == "changed during refresh" {
							stable = false
						}
						if calls == 2 && name == "owner changed during refresh" {
							f.l.Owners[0].StopSHA256 = digest("other")
						}
						if calls == 2 && name == "unavailable" {
							return f.a, errInventoryPreview
						}
						return f.a, nil
					}
					clock := func() time.Time {
						if calls == 1 && reads == 1 && name == "expired after first walk" ||
							calls == 2 && reads == 1 && name == "expired after refresh" ||
							calls == 3 && !checked && name == "expired after final challenge" ||
							reads == 3 && name == "expired after last walk" ||
							checked && name == "expired during recheck" {
							return now.Add(300 * time.Second)
						}
						if calls == 2 && name == "rollback after second walk" {
							return now.Add(time.Second)
						}
						if calls == 2 && name == "clock rollback" {
							return now
						}
						return now.Add(time.Millisecond)
					}
					got, err := verifyInventoryPreview(s, authority, f.l, clock, func(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, qualification inventoryWalkKeys, assignments string) (inventoryPairedIndex, bool) {
						reads++
						if len(journal) != 2 || journal[0].OwnerOperationID >= journal[1].OwnerOperationID ||
							!((journal[0] == source.Owner && journal[1] == fork.Owner) || (journal[0] == fork.Owner && journal[1] == source.Owner)) {
							t.Fatal("wrong journal owner scope")
						}
						local := observations(v, f.l.Owners)
						if reads == 2 && name == "new head during refresh" {
							for i := range local {
								if local[i].OrdinaryCommandSHA256 != "" {
									local[i].OrdinaryCommandSHA256 = digest("other")
								}
							}
						}
						if !pairedAssignmentsMatch(v, journal, local, assignments) {
							return inventoryPairedIndex{}, false
						}
						journal[0].ProjectID = ""
						if v.QualificationReceiptSHA256 != f.c.QualificationReceiptSHA256 || qualification.QualificationChallengeID != f.c.QualificationChallengeID ||
							calls != reads || checked != (reads == 3) || v.Owners[0].ProjectID == "" || v.OldGeneration.SHA256() != g.SHA256() {
							t.Fatal("reader not bound to a fresh authenticated scope")
						}
						actual, ok := pairedIndex(*f.c.Paired, v.Owners)
						if reads == 1 {
							change(&f.a)
						} else {
							switch name {
							case "lost snapshot during refresh":
								delete(actual.snapshots, pair.Binding.SnapshotID)
							case "lost fork during refresh":
								delete(actual.restores, restore.OperationID)
							case "unreadable after refresh":
								ok = false
							}
						}
						v.Owners[0].ProjectID = ""
						v.OldGeneration.Artifacts.Helper = ""
						return actual, ok
					}, func() bool {
						if calls != 3 || checked {
							t.Fatal("expected one local recheck after refresh")
						}
						if name == "lost fork during recheck" {
							f.c.Paired.Restores = nil
						}
						if name == "decision changed during recheck" {
							f.l.Decision[0] ^= 1
						}
						checked = true
						return stable
					}, nil)
					switch name {
					case "expired after first walk":
						if calls != 1 || reads != 1 || checked {
							t.Fatal("refreshed expired inventory")
						}
					case "expired after refresh", "clock rollback":
						if calls != 2 || reads != 1 || checked {
							t.Fatal("walked inventory after stale refresh")
						}
					case "expired after final challenge", "rollback after second walk":
						if calls != 3 || reads != 2 || checked {
							t.Fatal("rechecked after stale challenge")
						}
					default:
						if !checked && calls != 2 || checked && calls != 3 {
							t.Fatal("unexpected authority check count")
						}
					}
					if name == "unchanged" {
						if err != nil || reads != 3 || !checked || len(got.Owners) != 4 || got.Owners[0].ProjectID == "" || got.OldGeneration.SHA256() != g.SHA256() {
							t.Fatal("reader changed authenticated output", err)
						}
					} else if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryPreview{}) {
						t.Fatal("returned claims after authority changed")
					}
				})
			}
		})
		for _, tc := range []struct {
			name                                              string
			change                                            func(*inventoryPairedProofs, *inventoryPairedIndex)
			skipRead, expire, accept, omit, corrupt, failRead bool
		}{
			{name: "complete", accept: true},
			{name: "unknown version", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Version++ }, skipRead: true},
			{name: "duplicate snapshot", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Snapshots = append(p.Snapshots, pair) }, skipRead: true},
			{name: "duplicate fork", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Restores = append(p.Restores, restore) }, skipRead: true},
			{name: "source project", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) {
				p.Snapshots[0].Binding.ProjectID = id("first")
			}, skipRead: true},
			{name: "cross project fork", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Restores[0].OperationID = id("create") }, skipRead: true},
			{name: "self restore", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Restores[0].OperationID = id("source") }, skipRead: true},
			{name: "foreign manifest", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) {
				p.Restores[0].ManifestSHA256 = digest("foreign")
			}, skipRead: true},
			{name: "remote import", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) {
				p.Restores[0].PublicationID = id("publication")
			}, skipRead: true},
			{name: "ready", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) {
				p.Snapshots[0].Binding.State = hostruntime.RecoverySnapshotReady
			}, skipRead: true},
			{name: "disk size", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Snapshots[0].Binding.DiskMiB++ }},
			{name: "swapped commands", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) {
				p.Snapshots[0].CaptureSHA256, p.Snapshots[0].DeleteSHA256 = pair.DeleteSHA256, pair.CaptureSHA256
			}},
			{name: "changed fork command", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Restores[0].CommandSHA256 = digest("other") }},
			{name: "extra local fork", change: func(p *inventoryPairedProofs, _ *inventoryPairedIndex) { p.Restores = nil }},
			{name: "missing local fork", change: func(_ *inventoryPairedProofs, i *inventoryPairedIndex) { i.restores = nil }},
			{name: "missing local snapshot", change: func(_ *inventoryPairedProofs, i *inventoryPairedIndex) { i.snapshots = nil }},
			{name: "extra local snapshot", change: func(_ *inventoryPairedProofs, i *inventoryPairedIndex) {
				other := pair
				other.Binding.SnapshotID = id("other")
				i.snapshots[other.Binding.SnapshotID] = other
			}},
			{name: "expired during inspection", expire: true},
			{name: "reader refusal", failRead: true},
			{name: "owner only", skipRead: true, omit: true},
			{name: "bad signature", skipRead: true, corrupt: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := setup()
				m := f.c.Machines[0]
				m.Evidence = source
				f.c.Machines = append(f.c.Machines, m)
				f.l.Owners = append(f.l.Owners, source)
				f.c.Paired = &inventoryPairedProofs{Version: 1, Snapshots: []inventorySnapshotProof{pair}, Restores: []hostruntime.RecoveryRestoreBinding{restore}}
				actual := inventoryPairedIndex{map[string]inventorySnapshotProof{pair.Binding.SnapshotID: pair}, map[string]hostruntime.RecoveryRestoreBinding{restore.OperationID: restore}}
				if tc.change != nil {
					tc.change(f.c.Paired, &actual)
				}
				if tc.omit {
					f.c.Paired = nil
				}
				s := sign(&f, encode(f.c))
				if tc.corrupt {
					s.Signature[0] ^= 1
				}
				if tc.accept {
					refuse(t, f, s)
				}
				read := false
				clock := func() time.Time {
					if read && tc.expire {
						return now.Add(300 * time.Second)
					}
					return now
				}
				source := func() (inventoryAuthority, error) { return f.a, nil }
				got, err := verifyInventoryPreview(s, source, f.l, clock, func(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, qualification inventoryWalkKeys, assignments string) (inventoryPairedIndex, bool) {
					read = true
					if len(v.Owners) != 3 || v.ExportSHA256 != f.a.ExportSHA256 {
						t.Fatal("incorrect read scope")
					}
					return actual, !tc.failRead
				}, func() bool { return true }, nil)
				if read == tc.skipRead {
					t.Fatal("unexpected reader invocation count")
				}
				if tc.accept {
					if err != nil || len(got.Owners) != 3 {
						t.Fatal(err)
					}
				} else if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryPreview{}) {
					t.Fatal("expected refusal without claims")
				}
			})
		}
	})
	t.Run("paired decision binding", func(t *testing.T) {
		f := setup()
		f.l.Decision = encode(f.d)
		cp, err := bindDecision(CP{Enrollment: EnrollmentEnrolled, NodeID: f.c.NodeID}, Host{Hostname: f.l.Hostname, MachineIDHash: f.l.MachineIDHash}, f.c.InstallPlanSHA256, &f.d, FileSHA256(f.l.Decision))
		if err != nil || !pairedDecisionMatches(cp, f.l) {
			t.Fatal("bound decision refused", err)
		}
		f.d.Reference = "other valid review"
		f.l.Decision = encode(f.d)
		if _, err := DecodeDecision(f.l.Decision); err != nil || pairedDecisionMatches(cp, f.l) {
			t.Fatal("review substitution", err)
		}
		cp.DecisionSHA256 = FileSHA256(f.l.Decision)
		cp.Binding = BindingUnbound
		if pairedDecisionMatches(cp, f.l) {
			t.Fatal("unbound decision accepted")
		}
	})
	t.Run("reordered export", func(t *testing.T) {
		f := setup()
		f.c.Machines[0], f.c.Machines[1] = f.c.Machines[1], f.c.Machines[0]
		s := sign(&f, encode(f.c))
		got, err := composeInventoryPreview(s, f.a, f.l, now)
		if err != nil || !reflect.DeepEqual(got.Owners, want) {
			t.Fatal("unstable owner order", err)
		}
	})
	t.Run("owner cap", func(t *testing.T) {
		f := setup()
		for n := 2; n <= 1024; n++ {
			label := strconv.Itoa(n)
			m := f.c.Machines[0]
			m.Evidence = evidence(label, "first", label)
			f.c.Machines = append(f.c.Machines, m)
			f.l.Owners = append(f.l.Owners, m.Evidence)
			if n == 1023 {
				s := sign(&f, encode(f.c))
				got, err := composeInventoryPreview(s, f.a, f.l, now)
				if err != nil || len(got.Owners) != 1024 {
					t.Fatal("cap rejected", err)
				}
			}
		}
		s := sign(&f, encode(f.c))
		refuse(t, f, s)
	})
	t.Run("duplicate decision field", func(t *testing.T) {
		bad := f
		bad.l.Decision = append([]byte(`{"use":"production",`), f.l.Decision[1:]...)
		refuse(t, bad, signed)
	})
	for name, mutate := range map[string]func(*fixture){
		"v1 review":             func(f *fixture) { f.c.Kind = "shapebox-offline-teardown-inventory-v1" },
		"different renewal":     func(f *fixture) { f.c.QualificationChallengeID = id("another renewal") },
		"missing receipt hash":  func(f *fixture) { f.c.QualificationReceiptSHA256 = "" },
		"project admin":         func(f *fixture) { f.a.PlatformAdmin = false },
		"disabled":              func(f *fixture) { f.a.Disabled = true },
		"wrong actor":           func(f *fixture) { f.c.Actor = "other" },
		"untrusted key":         func(f *fixture) { f.a.PublicKey = make([]byte, 32) },
		"missing key":           func(f *fixture) { f.a.PublicKey = nil },
		"wrong purpose":         func(f *fixture) { f.c.Kind = "other" },
		"new review":            func(f *fixture) { f.a.Challenge = digest("next") },
		"stale snapshot":        func(f *fixture) { f.a.Snapshot++ },
		"expired":               func(f *fixture) { f.c.IssuedAt -= 300; f.c.ExpiresAt -= 300 },
		"future":                func(f *fixture) { f.c.IssuedAt++ },
		"overlong":              func(f *fixture) { f.c.ExpiresAt++ },
		"authority node":        func(f *fixture) { f.a.NodeID = "other" },
		"authority plan":        func(f *fixture) { f.a.InstallPlanSHA256 = digest("other") },
		"wrong hostname":        func(f *fixture) { f.l.Hostname = "other" },
		"wrong node":            func(f *fixture) { f.l.NodeID = "other" },
		"foreign row":           func(f *fixture) { f.c.Machines[0].NodeID = "other" },
		"prior install":         func(f *fixture) { f.c.Machines[1].InstallPlanSHA256 = digest("old") },
		"plan drift":            func(f *fixture) { f.l.InstallPlanSHA256 = digest("changed") },
		"loss override":         func(f *fixture) { f.d.WorkloadTeardown = WorkloadTeardownAcceptedLoss },
		"production":            func(f *fixture) { f.d.Use = "production" },
		"wrong host":            func(f *fixture) { f.l.MachineIDHash = digest("other") },
		"unaccepted generation": func(f *fixture) { f.c.Generation.WorkspaceInode++ },
		"conflicting generation": func(f *fixture) {
			f.c.Machines[0].Evidence.GenerationSHA256 = digest("other")
			f.l.Owners[1] = f.c.Machines[0].Evidence
		},
		"missing project": func(f *fixture) { f.c.Machines = f.c.Machines[:1] },
		"missing local":   func(f *fixture) { f.l.Owners = f.l.Owners[:1] },
		"empty":           func(f *fixture) { f.l.Owners = nil; f.c.Machines = nil },
		"swapped project": func(f *fixture) { f.c.Machines[0].Evidence.Owner.ProjectID = id("first") },
		"duplicate machine": func(f *fixture) {
			f.c.Machines[0].Evidence.Owner.MachineID = id("create-machine")
			f.l.Owners[1] = f.c.Machines[0].Evidence
		},
		"duplicate owner": func(f *fixture) {
			f.c.Machines[0].Evidence.Owner.OwnerOperationID = id("create")
			f.l.Owners[1] = f.c.Machines[0].Evidence
		},
		"another owner as head": func(f *fixture) {
			f.c.Machines[0].Evidence.HeadOperationID = id("create")
			f.l.Owners[1] = f.c.Machines[0].Evidence
		},
		"resume as owner": func(f *fixture) { f.c.Machines[1].Evidence.Owner.OwnerOperationID = id("resume") },
		"changed head":    func(f *fixture) { f.l.Owners[0].HeadOperationID = id("other") },
		"live":            func(f *fixture) { f.c.Machines[0].Deleted = false },
		"held":            func(f *fixture) { f.c.Machines[0].ReservationReleased = false },
		"missing stop":    func(f *fixture) { f.c.Machines[0].Evidence.StopSHA256 = ""; f.l.Owners[1] = f.c.Machines[0].Evidence },
		"changed delete":  func(f *fixture) { f.l.Owners[0].DeleteSHA256 = digest("other") },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup()
			mutate(&f)
			s := sign(&f, encode(f.c))
			refuse(t, f, s)
		})
	}
	t.Run("pin drift", func(t *testing.T) { stale := f; stale.a.ExportSHA256 = digest("stale"); refuse(t, stale, signed) })
	t.Run("tampered signature", func(t *testing.T) {
		s := signed
		s.Signature = bytes.Clone(s.Signature)
		s.Signature[0] ^= 1
		refuse(t, f, s)
	})
	for _, prefix := range []string{`{"Actor":"admin",`, `{"unexpected":1,`, strings.Repeat(" ", 4<<20) + "{"} {
		bad := setup()
		s := sign(&bad, append([]byte(prefix), signed.Body[1:]...))
		refuse(t, bad, s)
	}
}
