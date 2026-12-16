package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"

	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
	"golang.org/x/sys/unix"
)

// Materialize the stop and deletion journals read by both the planner and
// ObserveTeardownTerminalsAt. The snapshot and fork observations, generation,
// service states and authority remain fixtures, not an installed graph.
func checkpointReviewOwner(t *testing.T, f *fixture, a inventoryAssignment, generation string) inventoryOwnerEvidence {
	t.Helper()
	owner, head := a.OwnerOperationID, a.HeadOperationID
	base := laneWS + "/fleet/" + owner
	f.mkdir(base, 0700, 0, 0)
	if owner != head {
		f.mkdir(base+"/persistent-lineage", 0700, 0, 0)
	}
	f.mkdir(base+"/persistent", 0700, 0, 0)
	f.mkdir(base+"/persistent-deletions", 0700, 0, 0)
	stopped := dvStopped(head)
	stopped.CommandSHA256, stopped.GuestBootID = a.CommandSHA256, fxBoot
	stopped.Evidence = hostruntime.Evidence{
		GuestBootID: fxBoot, GuestReady: true, BlockProbeVerified: true, VMState: "Running",
		RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true,
		ChrootVerified: true, CleanupVerified: true,
		CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"},
	}
	deleted := dvReceipt(head)
	deleted.CommandSHA256, deleted.DeleteOperationID = a.CommandSHA256, sha([]byte(head + "-delete"))[:32]
	stop, receipt := dvJSON(t, stopped), dvJSON(t, deleted)
	f.write(base+"/persistent/"+head+".stopped.json", stop, 0600, 0, 0)
	for _, suffix := range []string{"intent", "receipt"} {
		f.write(base+"/persistent-deletions/"+head+"."+suffix+".json", receipt, 0600, 0, 0)
	}
	f.write(laneWS+"/fleet/"+head+".json", dvJSON(t, map[string]string{
		"owner": owner, "operation_id": head, "command_sha256": a.CommandSHA256,
	}), 0600, 0, 0)
	return inventoryOwnerEvidence{
		Owner:           hostruntime.RecoveryOwnerClaim{OwnerOperationID: owner, MachineID: a.MachineID, ProjectID: a.ProjectID},
		HeadOperationID: head, GenerationSHA256: generation, StopSHA256: sha(stop), DeleteSHA256: sha(receipt),
	}
}

// Host facts and the drain callback come from newFixture. The DATA mount
// identity, flock and retained service-agent ownership use real kernel state.
func checkpointReviewInstall(t *testing.T, g hostruntime.HostGeneration) *fixture {
	t.Helper()
	f := newFixture(t, fixtureOptions{workspace: true})
	mount, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
	if err != nil {
		t.Fatal(err)
	}
	f.ip.Snapshot.MountID, f.ip.Snapshot.MachineIDHash = strconv.FormatUint(mount, 10), g.MachineIDHash
	f.ip = serviceinstall.SealPlan(f.ip)
	f.live(func(h *liveHost) { h.MountID, h.MachineIDHash = f.ip.Snapshot.MountID, g.MachineIDHash })
	f.complete()
	f.enroll(fxNodeID)
	f.mounts = []string{"/"}
	f.env.Lock = func(name string) (io.Closer, error) {
		// Preserve the real flock while mapping the fixture prefix to
		// the logical name expected by the pinned DATA comparison.
		lock, err := serviceinstall.LockInstallData(f.host(name))
		if err != nil {
			return nil, err
		}
		defer lock.Close()
		fd, err := unix.FcntlInt(lock.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	for _, dir := range []string{laneWS, laneWS + "/fleet", laneWS + "/paired-snapshots", laneWS + "/snapshot-restores", "/authority"} {
		f.mkdir(dir, 0700, 0, 0)
	}
	return f
}

// Exercise the offline comparison under the planner's exclusive DATA lock.
// All walks verify signed qualification records. The installed comparator
// must still refuse this prefixed fixture with synthetic snapshot evidence.
func TestInventoryCheckpointLockedReview(t *testing.T) {
	requireRoot(t)
	t.Setenv("TMPDIR", "/dev/shm")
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
	baseGeneration := golden.Registration.OldGeneration
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	for _, tc := range []struct {
		name                                            string
		reads, authorities, challenges, walks, rechecks int
	}{
		{"stable", 4, 3, 3, 3, 1},
		{"change qualification during final challenge", 3, 3, 3, 3, 1},
		{"change qualification during recheck", 3, 3, 3, 3, 1},
		{"change qualification receipt", 2, 2, 2, 2, 0},
		{"hold during second walk", 3, 3, 3, 2, 0},
		{"advanced tip during second walk", 3, 3, 3, 2, 0},
		{"replace checkpoint during recheck", 4, 3, 3, 3, 1},
		{"change terminal during final challenge", 3, 3, 3, 2, 1},
		{"new owner during recheck", 3, 3, 3, 2, 1},
		{"authority unavailable", 1, 1, 0, 0, 0},
		{"witness unavailable", 1, 1, 1, 0, 0},
		{"refresh unavailable", 2, 2, 1, 1, 0},
		{"replace identical checkpoint", 2, 1, 1, 1, 0},
		{"change checkpoint after walks", 3, 2, 2, 2, 0},
		{"change terminal", 2, 2, 2, 2, 0},
		{"substitute ordinary project", 1, 1, 1, 1, 0},
		{"replace workspace", 3, 3, 3, 2, 1},
		{"change installed profile", 3, 3, 3, 2, 1},
		{"installed comparator", 1, 1, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			f := checkpointReviewInstall(t, baseGeneration)
			var profile hostruntime.Profile
			must(json.Unmarshal(f.profile, &profile))
			challenge := id(90)
			capture, executionKey := checkpointReviewQualification(t, f, baseGeneration, profile, challenge)
			g := capture.Lane
			decision := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: g.MachineIDHash,
				InstallPlanDigest: f.ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: fxNodeID, WorkloadTeardown: WorkloadTeardownCompleted,
				Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test"}
			local := inventoryObservation{NodeID: fxNodeID, Hostname: decision.Hostname, MachineIDHash: g.MachineIDHash,
				InstallPlanSHA256: f.ip.Digest, AcceptedGenerationSHA256: g.SHA256(), Decision: dvJSON(t, decision)}
			in := Input{InstallPlan: f.ip, InstallPlanFileSHA256: sha(dvJSON(t, f.ip)), Decision: &decision, DecisionSHA256: sha(local.Decision)}
			// Re-scope the synthetic authority to this installation. No
			// database, witness service or external custody is involved.
			set, head := assignmenttest.Mixed()
			set.NodeID, set.InstallPlanSHA256 = fxNodeID, f.ip.Digest
			head.Anchor.NodeID, head.Anchor.InstallPlanSHA256 = fxNodeID, f.ip.Digest
			set.GenerationSHA256, head.Anchor.GenerationSHA256 = g.SHA256(), g.SHA256()
			head.AssignmentsSHA256 = set.SHA256()
			const file = "/authority/assignments"
			checkpoint := dvJSON(t, head)
			f.write(file, checkpoint, 0400, 0, 0)
			source := inventoryAssignment{OwnerOperationID: id(5), HeadOperationID: id(5), MachineID: id(105), ProjectID: id(50), CommandSHA256: dvCommand}
			fork := inventoryAssignment{OwnerOperationID: id(17), HeadOperationID: id(17), MachineID: id(117), ProjectID: id(50), CommandSHA256: dvProfile}
			for _, a := range []inventoryAssignment{source, set.Owners[0], fork, set.Owners[1]} {
				local.Owners = append(local.Owners, checkpointReviewOwner(t, f, a, g.SHA256()))
			}
			// A signed export and matching local claims alone cannot supply
			// project ownership for ordinary commands. Keep the independent
			// assignment checkpoint unchanged for this substitution.
			if tc.name == "substitute ordinary project" {
				local.Owners[1].Owner.ProjectID = id(77)
			}
			journal := []hostruntime.RecoveryOwnerClaim{local.Owners[0].Owner, local.Owners[2].Owner}
			b := hostruntime.RecoverySnapshotBinding{SnapshotID: id(80), SourceMachineID: source.MachineID, ProjectID: source.ProjectID,
				State: hostruntime.RecoverySnapshotDeleted, DiskMiB: 64, ManifestSHA256: sha([]byte("manifest"))}
			paired := inventoryPairedProofs{Version: 1,
				Snapshots: []inventorySnapshotProof{{Binding: b, CaptureSHA256: sha([]byte("capture")), DeleteSHA256: sha([]byte("delete"))}},
				Restores: []hostruntime.RecoveryRestoreBinding{{OperationID: fork.OwnerOperationID, SnapshotID: b.SnapshotID,
					ManifestSHA256: b.ManifestSHA256, CommandSHA256: fork.CommandSHA256, SpecSHA256: sha([]byte("spec"))}}}
			now := time.Now().Unix()
			claims := inventoryClaims{Kind: inventoryExportKind, Actor: "admin", NodeID: fxNodeID, InstallPlanSHA256: f.ip.Digest,
				Challenge: sha([]byte("review")), QualificationChallengeID: challenge, QualificationReceiptSHA256: capture.ReceiptSHA256,
				Snapshot: 7, IssuedAt: now, ExpiresAt: now + 120, Generation: g, Paired: &paired}
			for _, e := range local.Owners {
				claims.Machines = append(claims.Machines, inventoryMachine{NodeID: fxNodeID, InstallPlanSHA256: f.ip.Digest, Evidence: e, Deleted: true, ReservationReleased: true})
			}
			key := ed25519.NewKeyFromSeed(make([]byte, 32))
			witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
			body := dvJSON(t, claims)
			signed := inventoryExport{Body: body, Signature: ed25519.Sign(key, body)}
			current := inventoryAuthority{Qualification: inventoryQualification{QualificationChallengeID: challenge, ExecutionPublicKey: executionKey},
				OrdinaryAssignments: head, PublicKey: key.Public().(ed25519.PublicKey), Actor: "admin", PlatformAdmin: true,
				NodeID: fxNodeID, InstallPlanSHA256: f.ip.Digest, Challenge: claims.Challenge, Snapshot: 7, ExportSHA256: sha(body)}
			before, err := Build(ctx, f.env, in)
			must(err)
			if before.Applicable || len(before.Unattributed) != 2 || !hasUnattributed(before, laneWS+"/paired-snapshots", ReasonInventoryRequired) ||
				!hasUnattributed(before, laneWS+"/snapshot-restores", ReasonInventoryRequired) {
				t.Fatalf("unexpected blockers: %+v", before.Unattributed)
			}
			reads, observations, challenges, walks, rechecks := 0, 0, 0, 0, 0
			var result inventoryPreview
			var original []hostruntime.TeardownTerminal
			after, err := buildWithLockedReview(ctx, f.env, in, func(p *planner, host Host, revalidate func() bool) error {
				if !pairedDecisionMatches(p.cp, local) || !p.pairedServicesStopped() {
					t.Fatal("unbound fixture")
				}
				pin, err := pinInventoryCheckpoint(ctx, p.fs, file)
				must(err)
				defer pin.close()
				root, err := p.pinPairedRoot(host, laneWS)
				must(err)
				defer root.close()
				assertLocked := func() {
					other, err := os.Open(f.host(fxData))
					must(err)
					defer other.Close()
					if err := unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
						t.Fatalf("expected exclusive DATA lock, got %v", err)
					}
				}
				w := &inventoryWitness{checkpointSHA256: sha(checkpoint), key: witness.Public().(ed25519.PublicKey)}
				w.readCheckpoint = func(ctx context.Context, buf []byte) (int, error) {
					assertLocked()
					reads++
					return pin.read(ctx, buf)
				}
				nonces := map[[32]byte]bool{}
				w.fetch = func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
					assertLocked()
					challenges++
					if tc.name == "witness unavailable" {
						return teardownproof.AssignmentAnchor{}, nil, errInventoryPreview
					}
					if node != fxNodeID || nonce == [32]byte{} || nonces[nonce] {
						t.Fatal("invalid witness challenge")
					}
					nonces[nonce] = true
					msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
					if challenges == 3 && tc.name == "change qualification during final challenge" {
						f.write(laneDir+"/operations/"+challenge+".receipt.json", []byte("{}"), 0600, 0, 0)
					}
					if challenges == 3 && tc.name == "change terminal during final challenge" {
						f.write(laneWS+"/fleet/"+source.OwnerOperationID+"/persistent/"+source.HeadOperationID+".stopped.json", []byte("{}"), 0600, 0, 0)
					}
					tip := head.Anchor
					if walks == 2 && tc.name == "advanced tip during second walk" {
						tip.Seq++
					}
					return tip, ed25519.Sign(witness, append(msg, dvJSON(t, tip)...)), nil
				}
				review := inventoryReview{witness: w, observe: func(context.Context) (inventoryAuthority, error) {
					assertLocked()
					observations++
					if tc.name == "authority unavailable" || tc.name == "refresh unavailable" && observations == 2 {
						return inventoryAuthority{}, errInventoryPreview
					}
					return current, nil
				}}
				if tc.name == "installed comparator" || tc.name == "authority unavailable" || tc.name == "witness unavailable" {
					// The production-root and runtime trust requirements must
					// still refuse this synthetic installation.
					result, err = p.comparePairedInventoryLocked(signed, review, local, host, revalidate)
					return err
				}
				retained, err := review.verify(ctx, signed, local, func(v inventoryPreview, observed []hostruntime.RecoveryOwnerClaim, qualification inventoryWalkKeys, digest string) (inventoryPairedIndex, bool) {
					assertLocked()
					walks++
					next, err := p.pinPairedRoot(host, laneWS)
					must(err)
					defer next.close()
					if next.descriptor.SHA256() != root.descriptor.SHA256() || !slices.Equal(observed, journal) {
						t.Fatal("workspace or journal scope changed")
					}
					fd, err := unix.FcntlInt(uintptr(root.children[len(root.children)-1]), unix.F_DUPFD_CLOEXEC, 0)
					must(err)
					workspace := os.NewFile(uintptr(fd), laneWS)
					defer workspace.Close()
					generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, profile, v.NodeID, qualification.ExecutionPublicKey, qualification.QualificationChallengeID, v.QualificationReceiptSHA256)
					if err != nil || generation != v.OldGeneration.SHA256() {
						if !(tc.name == "change qualification receipt" && walks == 2 ||
							(tc.name == "change qualification during final challenge" || tc.name == "change qualification during recheck") && walks == 3) {
							t.Fatalf("qualification mismatch: %v", err)
						}
						return inventoryPairedIndex{}, false
					}
					var ids []string
					for _, o := range v.Owners {
						ids = append(ids, o.OwnerOperationID)
					}
					terminals, err := hostruntime.ObserveTeardownTerminalsAt(ctx, workspace, ids)
					if err != nil || !pairedTerminalsMatch(v.NodeID, g.SHA256(), local.Owners, terminals) || !pairedAssignmentsMatch(v, observed, terminals, digest) {
						return inventoryPairedIndex{}, false
					}
					if walks == 1 {
						original = slices.Clone(terminals)
					}
					if _, ok := p.pairedOwnerReceipts(laneWS, ids); !ok {
						t.Fatal("missing local deletion proof")
					}
					switch {
					case walks == 1 && tc.name == "change qualification receipt":
						f.write(laneDir+"/operations/"+challenge+".receipt.json", []byte("{}"), 0600, 0, 0)
					case walks == 1 && tc.name == "replace identical checkpoint":
						f.write(file+".new", checkpoint, 0400, 0, 0)
						must(os.Rename(f.host(file+".new"), f.host(file)))
					case walks == 2 && tc.name == "change checkpoint after walks":
						must(os.Chmod(f.host(file), 0600))
						f.write(file, []byte("{}"), 0600, 0, 0)
					case walks == 1 && tc.name == "change terminal":
						f.write(laneWS+"/fleet/"+source.OwnerOperationID+"/persistent/"+source.HeadOperationID+".stopped.json", []byte("{}"), 0600, 0, 0)
					case walks == 2 && tc.name == "hold during second walk":
						current.Snapshot++
					case walks == 2 && tc.name == "replace workspace":
						must(os.Rename(f.host(laneWS), f.host(laneWS+".old")))
						for _, dir := range []string{laneWS, laneWS + "/paired-snapshots", laneWS + "/snapshot-restores"} {
							f.mkdir(dir, 0700, 0, 0)
						}
					case walks == 2 && tc.name == "change installed profile":
						f.write(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", []byte("{}"), 0600, 0, 0)
					}
					return pairedIndex(paired, v.Owners)
				}, func() bool {
					assertLocked()
					rechecks++
					if tc.name == "replace checkpoint during recheck" {
						f.write(file+".new", checkpoint, 0400, 0, 0)
						must(os.Rename(f.host(file+".new"), f.host(file)))
					}
					if !revalidate() || !p.pairedServicesStopped() {
						return false
					}
					if tc.name == "new owner during recheck" {
						f.mkdir(laneWS+"/fleet/"+id(700), 0700, 0, 0)
					}
					if tc.name == "change qualification during recheck" {
						f.write(laneDir+"/operations/"+challenge+".receipt.json", []byte("{}"), 0600, 0, 0)
					}
					final, err := p.pinPairedRoot(host, laneWS)
					if err != nil {
						return false
					}
					defer final.close()
					return final.mount == root.mount && final.descriptor.SHA256() == root.descriptor.SHA256() && root.terminalsUnchanged(ctx, original)
				})
				if err == nil {
					if retained.checkpointSHA256 != FileSHA256(checkpoint) || !reflect.DeepEqual(retained.signed, signed) {
						t.Fatal("wrong signed review or independent checkpoint")
					}
				} else if !reflect.DeepEqual(retained, verifiedInventory{}) {
					t.Fatal("refusal exposed signed evidence")
				}
				result = retained.preview
				return err
			})
			if reads != tc.reads || observations != tc.authorities || challenges != tc.challenges || walks != tc.walks || rechecks != tc.rechecks {
				t.Fatalf("unexpected progress: %d reads, %d observations, %d challenges, %d walks, %d rechecks, err=%v", reads, observations, challenges, walks, rechecks, err)
			}
			if tc.name == "stable" {
				must(err)
				if after.Applicable || after.Digest != before.Digest || result.Version != 2 || len(result.Owners) != len(local.Owners) {
					t.Fatal("preview changed the blocked plan or lost an owner")
				}
				for i, owner := range result.Owners {
					if owner != local.Owners[i].Owner {
						t.Fatal("preview changed the owner projection")
					}
				}
			} else if err != errInventoryPreview || !reflect.DeepEqual(result, inventoryPreview{}) || !reflect.DeepEqual(after, Plan{}) {
				t.Fatal("refusal exposed a preview or plan", err)
			}
			lock, err := serviceinstall.LockInstallData(f.host(fxData))
			must(err)
			must(lock.Close())
		})
	}
}
