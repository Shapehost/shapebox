package nodeteardown

import (
	"bytes"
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
	pairedComparator(t, false)
}

func TestTeardownPairedComposed(t *testing.T) {
	pairedComparator(t, true)
}

func pairedComparator(t *testing.T, composed bool) {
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
		Pairs                      int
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
	if (input.Pairs != 1 && input.Pairs != 2) || len(owners) != 2*input.Pairs || !slices.Equal(owners, q.Owners) || len(history) != input.Pairs {
		t.Fatal("expected a distinct source and fork per snapshot")
	}
	ids := make([]string, len(owners))
	for i, o := range owners {
		ids[i] = o.OwnerOperationID
	}
	terminals, err := hostruntime.ObserveTeardownTerminalsAt(ctx, root, ids)
	must(err)
	generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, root, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
	must(err)
	if generation != q.OldGeneration.SHA256() {
		t.Fatal("generation mismatch")
	}
	// The fixture assigns the later snapshot ID to the warm source.
	// Match restores by snapshot identity, independently of owner order.
	last := len(history) - 1
	forks := hostruntime.RebootRestoreBindings(graph)
	if len(forks) != len(history) {
		t.Fatal("incomplete restore set")
	}
	pair := inventoryPairedProofs{Version: 1}
	for i, item := range history {
		if warm := item.Capture.SourceStartOperationID != item.Capture.DiskOwnerOperationID; warm != (i == 1) {
			t.Fatal("expected ordinary capture followed by warm capture in mixed fixture")
		}
		pair.Snapshots = append(pair.Snapshots, inventorySnapshotProof{Binding: item.Binding, CaptureSHA256: item.Capture.SHA256(), DeleteSHA256: item.Delete.SHA256()})
		for _, fork := range forks {
			if fork.SnapshotID == item.Binding.SnapshotID {
				pair.Restores = append(pair.Restores, fork)
			}
		}
		if len(pair.Restores) != i+1 {
			t.Fatal("expected exactly one fork for each snapshot")
		}
	}
	var f *fixture
	var ip serviceinstall.Plan
	if composed {
		f = composedInstall(t, q, input.Public, input.Pairs == 2)
		ip = f.ip
	} else {
		smoke, trust := previewConfig(t, q.FleetProfile, q.NodeID, input.Public)
		ip = serviceinstall.Plan{SmokeProfile: smoke, RuntimeTrust: trust}
		ip.Config.Runtime = &serviceinstall.RuntimeConfig{Capacity: q.FleetLimits}
		ip = serviceinstall.SealPlan(ip)
	}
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
	if composed {
		comparePairedInstallation(t, ctx, f, q, decision, local, claims, input.Public, graph.SHA256())
		return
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
		snapshot:      history[last].Records[4].Path,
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
		name             string
		record           *os.File
		substitute       func(*inventorySnapshotProof, *hostruntime.RecoveryRestoreBinding)
		planChanged      bool
		capacityChangeAt int
		omitFork         bool
	}{
		{name: "stable"},
		{name: "capacity changed before second walk", capacityChangeAt: 2},
		{name: "capacity changed before final walk", capacityChangeAt: 3},
		{name: "signed fork omitted", omitFork: true},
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
			if tc.substitute != nil || tc.omitFork {
				proofs := pair
				proofs.Snapshots = slices.Clone(pair.Snapshots)
				proofs.Restores = slices.Clone(pair.Restores)
				if tc.omitFork {
					proofs.Restores = proofs.Restores[:last]
				} else {
					tc.substitute(&proofs.Snapshots[last], &proofs.Restores[last])
				}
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
			ip := ip
			runtime := *ip.Config.Runtime
			ip.Config.Runtime = &runtime
			review := inventoryReview{observe: func(context.Context) (inventoryAuthority, error) {
				assertLocked(t)
				reads++
				// The caller can reuse both transport buffers as soon as
				// the first observation starts.
				if reads == 1 {
					clear(signed.Body)
					clear(signed.Signature)
				}
				if reads == tc.capacityChangeAt {
					runtime.Capacity.DiskMiB++
				}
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
			// Construct the node observation independently under the DATA
			// lock. The synthetic authority above keeps its own claims.
			initial, err := p.pinPairedRoot(host, q.FleetProfile.Workspace)
			must(err)
			defer initial.close()
			selection := inventoryQualification{QualificationChallengeID: input.Challenge, ExecutionPublicKey: input.Public}
			if tc.name == "stable" {
				if records, e := initial.journalEvidence(ctx, q.FleetProfile, q.NodeID, selection, sum([]byte("other receipt"))); e == nil || records != nil {
					t.Fatal("accepted wrong receipt")
				}
			}
			observed := local
			observed.Owners, err = initial.journalEvidence(ctx, q.FleetProfile, q.NodeID, selection, input.Receipt)
			must(err)
			if !slices.Equal(observed.Owners, local.Owners) {
				t.Fatal("independent owner evidence differs")
			}
			got, err := p.reviewPairedInventoryLocked(signed, review, observed, host, func() bool { assertLocked(t); checks++; return !tc.planChanged })
			assertLocked(t)
			if !slices.Equal(p.unattributed, blockers) {
				t.Fatal("changed planner blockers")
			}
			if tc.substitute != nil || tc.omitFork || tc.record != nil || tc.planChanged || tc.capacityChangeAt != 0 {
				if err == nil || !reflect.DeepEqual(got, pairedInventoryReview{}) {
					t.Fatal("expected refusal with empty preview")
				}
				if tc.substitute != nil || tc.omitFork {
					if reads != 1 || drains != 1 || checks != 0 {
						t.Fatal("wrong signed mismatch boundary", reads, drains, checks)
					}
				} else if tc.capacityChangeAt != 0 {
					if reads != tc.capacityChangeAt || drains != tc.capacityChangeAt || checks != tc.capacityChangeAt-2 {
						t.Fatal("wrong request change boundary", reads, drains, checks)
					}
				} else if tc.planChanged {
					if reads != 3 || drains != 2 || checks != 1 {
						t.Fatal("continued after failed plan recheck", reads, drains, checks)
					}
				} else if !changed || reads != 3 || drains != 3 || checks != 1 {
					t.Fatal("wrong final authority boundary", reads, drains, checks)
				}
			} else if err != nil || got.preview.Version != 2 || !slices.Equal(got.preview.Owners, owners) || reads != 3 || drains != 3 || checks != 1 {
				t.Fatal("real paired preview", err, reads, drains, checks)
			} else {
				want := dvJSON(t, candidate)
				if !bytes.Equal(got.signed.Body, want) || !bytes.Equal(got.signed.Signature, ed25519.Sign(key, want)) ||
					got.preview.ExportSHA256 != FileSHA256(want) || got.checkpointSHA256 != "" ||
					got.requestSHA256 != FileSHA256(dvJSON(t, q)) || got.graphSHA256 != graph.SHA256() {
					t.Fatal("wrong signed review, checkpoint or local digests")
				}
			}
		})
	}
}
