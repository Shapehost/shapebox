package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Called only by hostruntime.TestTeardownPreviewFixture. The comparator
// requires the actual absolute installed trust path. Never write into a
// normal installation, even when running the rest of the root-only suite.
func previewConfig(t *testing.T, profile hostruntime.Profile, node, key string) (*serviceinstall.Pin, *serviceinstall.Pin) {
	t.Helper()
	const dir = serviceinstall.TeardownConfigRoot
	var fs unix.Statfs_t
	var st unix.Stat_t
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 || unix.Lstat(dir, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || unix.Statfs(dir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("requires empty private tmpfs at " + dir)
	}
	mount, err := statxMountID(unix.AT_FDCWD, dir)
	parent, e := statxMountID(unix.AT_FDCWD, "/etc")
	if err != nil || e != nil || mount == parent {
		t.Fatal("requires separate config mount")
	}
	write := func(name string, v any) *serviceinstall.Pin {
		path := dir + "/" + name
		raw := dvJSON(t, v)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		})
		_, err = f.Write(raw)
		if closeErr := f.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		return &serviceinstall.Pin{Path: path, SHA256: sum(raw)}
	}
	return write("smoke-profile.json", profile), write("runtime-trust.json", map[string]string{"node_id": node, "public_key": key})
}

// The service state, install plan and signer are synthetic. Preserve the
// planner's two blockers and run the real drain, descriptor walks, terminal
// readers, graph and paired evidence comparison under one exclusive lock.
func TestTeardownPreviewComparator(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated teardown fixture")
	}
	requireRoot(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var input struct {
		Request                    hostruntime.RecoveryInventoryRequest
		Public, Challenge, Receipt string
	}
	must(json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&input))
	q := input.Request
	ws := q.FleetProfile.Workspace
	data := q.Root.AllowedParent
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	graph, err := hostruntime.InspectTeardownInventory(ctx, q)
	must(err)
	root, err := os.Open(ws)
	must(err)
	defer root.Close()
	history, err := hostruntime.VerifyDeletedSnapshotHistoryAt(ctx, root)
	must(err)
	owners, err := hostruntime.VerifyDeletedSnapshotOwnersAt(ctx, root)
	must(err)
	if len(owners) != 2 || !slices.Equal(owners, q.Owners) || len(history) != 1 {
		t.Fatal("source and fork required")
	}
	terminals, err := hostruntime.ObserveTeardownTerminalsAt(ctx, root, []string{owners[0].OwnerOperationID, owners[1].OwnerOperationID})
	must(err)
	generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, root, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
	must(err)
	if generation != q.OldGeneration.SHA256() {
		t.Fatal("generation mismatch")
	}
	item := history[0]
	fork, ok := hostruntime.RebootRestoreBindings(graph)[owners[1].OwnerOperationID]
	if !ok {
		t.Fatal("missing local restore")
	}
	pair := inventoryPairedProofs{Version: 1, Snapshots: []inventorySnapshotProof{{Binding: item.Binding, CaptureSHA256: item.Capture.SHA256(), DeleteSHA256: item.Delete.SHA256()}}, Restores: []hostruntime.RecoveryRestoreBinding{fork}}
	smoke, trust := previewConfig(t, q.FleetProfile, q.NodeID, input.Public)
	ip := serviceinstall.Plan{SmokeProfile: smoke, RuntimeTrust: trust}
	ip.Config.Runtime = &serviceinstall.RuntimeConfig{Capacity: q.FleetLimits}
	ip = serviceinstall.SealPlan(ip)
	decision := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: q.OldGeneration.MachineIDHash, InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: q.NodeID, WorkloadTeardown: WorkloadTeardownCompleted, Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test"}
	local := inventoryObservation{NodeID: q.NodeID, Hostname: decision.Hostname, MachineIDHash: decision.MachineIDHash, InstallPlanSHA256: ip.Digest, AcceptedGenerationSHA256: generation, Decision: dvJSON(t, decision)}
	now := time.Now().Unix()
	claims := inventoryClaims{Kind: inventoryExportKind, Actor: "admin", NodeID: q.NodeID, InstallPlanSHA256: ip.Digest, Challenge: sum([]byte("preview")), QualificationChallengeID: input.Challenge, QualificationReceiptSHA256: input.Receipt, Snapshot: 1, IssuedAt: now, ExpiresAt: now + 120, Generation: q.OldGeneration, Paired: &pair}
	for i, r := range terminals {
		e := inventoryOwnerEvidence{Owner: owners[i], HeadOperationID: r.HeadOperationID, GenerationSHA256: generation, StopSHA256: r.StopSHA256, DeleteSHA256: r.DeleteSHA256}
		local.Owners = append(local.Owners, e)
		claims.Machines = append(claims.Machines, inventoryMachine{NodeID: q.NodeID, InstallPlanSHA256: ip.Digest, Deleted: true, ReservationReleased: true, Evidence: e})
	}
	if !pairedOwnerResultsMatch(local.Owners, graph) {
		t.Fatal("terminal graph mismatch")
	}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	fs, err := openFS("/", 0)
	must(err)
	defer fs.close()
	mount, err := statxMountID(unix.AT_FDCWD, data.Path)
	must(err)
	host := Host{Hostname: decision.Hostname, MachineIDHash: decision.MachineIDHash, DataDir: data.Path, DataDevice: data.Identity.Device, DataInode: data.Identity.Inode, MountID: strconv.FormatUint(mount, 10)}
	other, err := os.Open(data.Path)
	must(err)
	defer other.Close()
	assertLocked := func(t *testing.T) {
		if unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("lost DATA lock")
		}
	}
	blockers := []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}, {Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}}
	// The hostruntime test passes the two generated records by descriptor.
	qualification := os.NewFile(3, "qualification")
	snapshot := os.NewFile(4, "deletion")
	defer qualification.Close()
	defer snapshot.Close()
	for file, relative := range map[*os.File]string{
		qualification: "qualification/operations/" + input.Challenge + ".receipt.json",
		snapshot:      item.Records[4].Path,
	} {
		if !filepath.IsLocal(relative) {
			t.Fatal("expected a workspace-relative record")
		}
		expected, err := os.Lstat(filepath.Join(ws, relative))
		must(err)
		actual, err := file.Stat()
		must(err)
		var st unix.Stat_t
		must(unix.Fstat(int(file.Fd()), &st))
		if !expected.Mode().IsRegular() || !os.SameFile(actual, expected) || st.Nlink != 1 {
			t.Fatal("unexpected mutation descriptor")
		}
	}
	// Re-sign each substitution so that only comparison with the actual
	// closed pair can reject it. A changed manifest must agree across the
	// capture and fork or it would be rejected before the first walk.
	wrong := sum([]byte("different fixture evidence"))
	for _, tc := range []struct {
		name        string
		record      *os.File
		substitute  func(*inventorySnapshotProof, *hostruntime.RecoveryRestoreBinding)
		planChanged bool
	}{
		{name: "stable"},
		{name: "signed deletion substitution", substitute: func(s *inventorySnapshotProof, _ *hostruntime.RecoveryRestoreBinding) { s.DeleteSHA256 = wrong }},
		{name: "signed capture substitution", substitute: func(s *inventorySnapshotProof, _ *hostruntime.RecoveryRestoreBinding) { s.CaptureSHA256 = wrong }},
		{name: "signed fork command substitution", substitute: func(_ *inventorySnapshotProof, r *hostruntime.RecoveryRestoreBinding) { r.CommandSHA256 = wrong }},
		{name: "signed fork spec substitution", substitute: func(_ *inventorySnapshotProof, r *hostruntime.RecoveryRestoreBinding) { r.SpecSHA256 = wrong }},
		{name: "signed paired manifest substitution", substitute: func(s *inventorySnapshotProof, r *hostruntime.RecoveryRestoreBinding) {
			s.Binding.ManifestSHA256, r.ManifestSHA256 = wrong, wrong
		}},
		{name: "plan changed on final recheck", planChanged: true},
		{name: "qualification changed at final authority", record: qualification},
		{name: "deleted snapshot changed at final authority", record: snapshot},
		{name: "stable after restoration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			lock, err := serviceinstall.LockInstallData(data.Path)
			must(err)
			defer func() {
				if err := lock.Close(); err != nil {
					t.Error(err)
				}
				if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Errorf("lock retained: %v", err)
				} else if err := unix.Flock(int(other.Fd()), unix.LOCK_UN); err != nil {
					t.Error(err)
				}
			}()
			candidate := claims
			if tc.substitute != nil {
				proofs := pair
				proofs.Snapshots = slices.Clone(pair.Snapshots)
				proofs.Restores = slices.Clone(pair.Restores)
				tc.substitute(&proofs.Snapshots[0], &proofs.Restores[0])
				candidate.Paired = &proofs
			}
			raw := dvJSON(t, candidate)
			signed := inventoryExport{Body: raw, Signature: ed25519.Sign(key, raw)}
			current := inventoryAuthority{Qualification: inventoryQualification{QualificationChallengeID: input.Challenge, ExecutionPublicKey: input.Public},
				PublicKey: key.Public().(ed25519.PublicKey), Actor: "admin", PlatformAdmin: true, NodeID: q.NodeID, InstallPlanSHA256: ip.Digest,
				Challenge: claims.Challenge, Snapshot: claims.Snapshot, ExportSHA256: sum(raw)}
			reads, drains, checks := 0, 0, 0
			changed := false
			defer func() {
				if changed {
					_, err := tc.record.WriteAt([]byte("{"), 0)
					if err != nil {
						t.Error(err)
					}
				}
			}()
			review := inventoryReview{observe: func(context.Context) (inventoryAuthority, error) {
				assertLocked(t)
				reads++
				if reads == 3 && tc.record != nil {
					var b [1]byte
					_, err := tc.record.ReadAt(b[:], 0)
					must(err)
					if b[0] != '{' {
						t.Fatal("missing fixture object")
					}
					_, err = tc.record.WriteAt([]byte("!"), 0)
					must(err)
					changed = true
				}
				return current, nil
			}}
			env := Environment{Root: "/", heldData: lock,
				Mounts: func() ([]string, error) { return []string{"/", serviceinstall.TeardownConfigRoot}, nil },
				Units: func(_ context.Context, name string) (serviceinstall.ServiceState, error) {
					return serviceinstall.ServiceState{LoadState: "loaded", ActiveState: "inactive", FragmentPath: serviceinstall.TeardownUnitDir + "/" + name}, nil
				}, Drain: func(ctx context.Context, profile hostruntime.Profile) error {
					assertLocked(t)
					drains++
					return serviceinstall.VerifyRuntimeWorkspaceDrained(ctx, profile)
				}}
			p := planner{ctx: ctx, fs: fs, env: env, ip: ip, shape: ShapeComplete, unattributed: slices.Clone(blockers), workload: decision.WorkloadTeardown,
				cp: CP{Binding: BindingDecisionRecord, Verification: VerificationCPUnverified, Use: UseLabDrill, Enrollment: EnrollmentEnrolled, NodeID: q.NodeID, DecisionSHA256: sum(local.Decision)}}
			p.layout.DataDir = data.Path
			got, err := p.comparePairedInventoryLocked(signed, review, local, host, func() bool { assertLocked(t); checks++; return !tc.planChanged })
			assertLocked(t)
			if !slices.Equal(p.unattributed, blockers) {
				t.Fatal("changed planner blockers")
			}
			if tc.substitute != nil || tc.record != nil || tc.planChanged {
				if err == nil || !reflect.DeepEqual(got, inventoryPreview{}) {
					t.Fatal("expected refusal with empty preview")
				}
				if tc.substitute != nil {
					if reads != 1 || drains != 1 || checks != 0 {
						t.Fatal("wrong signed mismatch boundary", reads, drains, checks)
					}
				} else if tc.planChanged {
					if reads != 3 || drains != 2 || checks != 1 {
						t.Fatal("continued after failed plan recheck", reads, drains, checks)
					}
				} else if !changed || reads != 3 || drains != 3 || checks != 1 {
					t.Fatal("wrong final authority boundary", reads, drains, checks)
				}
			} else if err != nil || got.Version != 2 || !slices.Equal(got.Owners, owners) || reads != 3 || drains != 3 || checks != 1 {
				t.Fatal("real paired preview", err, reads, drains, checks)
			}
		})
	}
}
