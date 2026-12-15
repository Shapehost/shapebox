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
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Exercise the private comparator under a real installer lock on the
// disposable hostruntime fixture, with synthetic assignment custody.
func TestTeardownOrdinaryComparator(t *testing.T) {
	ordinaryComparator(t, false)
}

// The inventory reader needs the real /proc/self/fd to reopen O_PATH
// pins. Require the read-only container and private mounts before writing
// any synthetic installed file, then remove only the fixture's paths.
func guardComposedInstall(t *testing.T, data string) {
	t.Helper()
	var root unix.Statfs_t
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		filepath.Dir(data) != "/root" || filepath.Clean(data) != data || !strings.HasPrefix(filepath.Base(data), ".reboot-inventory-") {
		t.Fatal("requires the disposable read-only teardown container")
	}
	for _, dir := range []string{"/root", "/etc", "/opt", "/var/lib"} {
		var fs unix.Statfs_t
		var st unix.Stat_t
		mount, e := statxMountID(unix.AT_FDCWD, dir)
		parent, err := statxMountID(unix.AT_FDCWD, filepath.Dir(dir))
		if e != nil || err != nil || mount == parent || unix.Lstat(dir, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
			unix.Statfs(dir, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
			t.Fatal("requires separate private tmpfs", dir)
		}
	}
	paths := []string{"/etc/systemd", "/etc/source", serviceinstall.TeardownConfigRoot, serviceinstall.TeardownReleaseRoot, serviceinstall.TeardownMountTarget}
	for _, p := range paths {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("requires fresh fixture path", p)
		}
	}
	entries, err := os.ReadDir(data)
	if err != nil || len(entries) != 1 || entries[0].Name() != "runtime" || !entries[0].IsDir() {
		t.Fatal("requires fresh two-owner DATA fixture")
	}
	t.Cleanup(func() {
		for _, p := range paths {
			if err := os.RemoveAll(p); err != nil {
				t.Error(err)
			}
		}
	})
}

func TestTeardownOrdinaryComposed(t *testing.T) {
	ordinaryComparator(t, true)
}

func ordinaryComparator(t *testing.T, composed bool) {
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
	owners := q.Owners
	if len(owners) != 2 {
		t.Fatal("expected two owners")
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
	var f *fixture
	var ip serviceinstall.Plan
	if composed {
		f = newFixtureAt(t, fixtureOptions{workspace: true}, "/", data.Path)
		f.profile = dvJSON(t, q.FleetProfile)
		f.trust = dvJSON(t, map[string]string{"node_id": q.NodeID, "public_key": input.Public})
		f.write(f.ip.SmokeProfile.Path, f.profile, 0600, 0, 0)
		f.ip.SmokeProfile.SHA256 = sum(f.profile)
		f.ip.RuntimeTrust = &serviceinstall.Pin{Path: "/etc/source/trust.json", SHA256: sum(f.trust)}
		f.write(f.ip.RuntimeTrust.Path, f.trust, 0600, 0, 0)
		f.ip.Config.Runtime = &serviceinstall.RuntimeConfig{TrustFile: f.ip.RuntimeTrust.Path, Capacity: q.FleetLimits}
		mount, err := statxMountID(unix.AT_FDCWD, data.Path)
		must(err)
		f.ip.Snapshot.MountID = strconv.FormatUint(mount, 10)
		f.ip.Snapshot.MachineIDHash = q.OldGeneration.MachineIDHash
		f.ip = serviceinstall.SealPlan(f.ip)
		must(serviceinstall.ValidatePlan(f.ip))
		f.complete()
		f.enroll(q.NodeID)
		f.live(func(h *liveHost) {
			h.MachineIDHash = f.ip.Snapshot.MachineIDHash
			h.MountID = f.ip.Snapshot.MountID
		})
		f.env.Mounts = ProductionEnvironment().Mounts
		f.env.Lock = ProductionEnvironment().Lock
		f.env.Drain = serviceinstall.VerifyRuntimeWorkspaceDrained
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
	claims := inventoryClaims{Kind: inventoryExportKind, Actor: "admin", NodeID: q.NodeID, InstallPlanSHA256: ip.Digest, Challenge: sum([]byte("preview")), QualificationChallengeID: input.Challenge, QualificationReceiptSHA256: input.Receipt, Snapshot: 1, IssuedAt: now, ExpiresAt: now + 120, Generation: q.OldGeneration}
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

	witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	set := inventoryAssignments{Kind: teardownproof.AssignmentsKind, NodeID: q.NodeID, InstallPlanSHA256: ip.Digest, GenerationSHA256: generation}
	for i, r := range terminals {
		set.Owners = append(set.Owners, inventoryAssignment{OwnerOperationID: r.OwnerOperationID, ProjectID: owners[i].ProjectID, MachineID: owners[i].MachineID, HeadOperationID: r.HeadOperationID, CommandSHA256: r.OrdinaryCommandSHA256})
	}
	anchor := teardownproof.AssignmentAnchor{NodeID: q.NodeID, InstallPlanSHA256: ip.Digest, GenerationSHA256: generation, Seq: 1, Hash: [32]byte{1}}
	cases := []string{"stable", "omitted owner", "substituted project", "wrong receipt", "blocker", "capacity drift", "failed rebuild", "final checkpoint"}
	if composed {
		cases = []string{"stable", "unit drift", "final checkpoint"}
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			var lock *os.File
			if !composed {
				var err error
				lock, err = serviceinstall.LockInstallData(data.Path)
				must(err)
			}
			defer func() {
				if lock != nil {
					if err := lock.Close(); err != nil {
						t.Error(err)
					}
				}
				if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Errorf("lock retained: %v", err)
				} else if err := unix.Flock(int(other.Fd()), unix.LOCK_UN); err != nil {
					t.Error(err)
				}
			}()

			candidate, observed, ledger := claims, local, set
			candidate.Machines = slices.Clone(claims.Machines)
			observed.Owners = slices.Clone(local.Owners)
			receipt := input.Receipt
			var blockers []Unattributed
			switch name {
			case "omitted owner":
				// Even a matching signed export, local list and witness
				// cannot omit an owner discovered on disk.
				candidate.Machines = candidate.Machines[:1]
				observed.Owners = observed.Owners[:1]
				ledger.Owners = ledger.Owners[:1]
			case "substituted project":
				candidate.Machines[0].Evidence.Owner.ProjectID = owners[1].ProjectID
				observed.Owners[0] = candidate.Machines[0].Evidence
			case "wrong receipt":
				receipt = sum([]byte("other"))
				candidate.QualificationReceiptSHA256 = receipt
			case "blocker":
				blockers = []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}}
			}
			slices.Reverse(observed.Owners)
			head := teardownproof.AssignmentHead{Anchor: anchor, AssignmentsSHA256: ledger.SHA256()}
			checkpoint := dvJSON(t, head)
			raw := dvJSON(t, candidate)
			signed := inventoryExport{Body: raw, Signature: ed25519.Sign(key, raw)}
			current := inventoryAuthority{Qualification: inventoryQualification{QualificationChallengeID: input.Challenge, ExecutionPublicKey: input.Public},
				PublicKey: key.Public().(ed25519.PublicKey), Actor: "admin", PlatformAdmin: true, NodeID: q.NodeID, InstallPlanSHA256: ip.Digest,
				Challenge: claims.Challenge, Snapshot: claims.Snapshot, ExportSHA256: sum(raw)}
			reads, drains, checks := 0, 0, 0

			current.OrdinaryAssignments = head
			ip := ip
			runtime := *ip.Config.Runtime
			ip.Config.Runtime = &runtime
			checkpointReads := 0
			challenges := map[[32]byte]bool{}
			review := inventoryReview{
				observe: func(context.Context) (inventoryAuthority, error) {
					assertLocked(t)
					reads++
					if name == "unit drift" && reads == 3 {
						unit := f.units[serviceinstall.NodeUnitName]
						t.Cleanup(func() { f.units[serviceinstall.NodeUnitName] = unit })
						changed := unit
						changed.UnitFileState = "enabled"
						f.units[serviceinstall.NodeUnitName] = changed
					}
					if name == "capacity drift" && reads == 3 {
						runtime.Capacity.DiskMiB++
					}
					return current, nil
				},
				witness: &inventoryWitness{key: witness.Public().(ed25519.PublicKey), checkpointSHA256: sum(checkpoint),
					readCheckpoint: func(_ context.Context, b []byte) (int, error) {
						assertLocked(t)
						checkpointReads++
						if name == "final checkpoint" && checkpointReads == 4 {
							checkpoint[0] ^= 1
						}
						return bytes.NewReader(checkpoint).ReadAt(b, 0)
					},
					fetch: func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
						assertLocked(t)
						if node != q.NodeID || challenges[nonce] || len(challenges) != drains {
							t.Fatal("unexpected witness challenge")
						}
						challenges[nonce] = true
						msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
						return anchor, ed25519.Sign(witness, append(msg, dvJSON(t, anchor)...)), nil
					},
				},
			}
			var got pairedInventoryReview
			var err error
			if composed {
				in := Input{InstallPlan: ip, InstallPlanFileSHA256: sum(dvJSON(t, ip)), Decision: &decision, DecisionSHA256: sum(local.Decision)}
				before, e := Build(ctx, f.env, in)
				obj, found := objectOf(before, ws)
				if e != nil || !before.Applicable || !found || obj.Attribution != AttributionDrainVerifiedRetained {
					t.Fatal("ordinary history not attributed", e, before.Unattributed)
				}
				env := f.env
				locks, builds := 0, 0
				env.Lock = func(path string) (io.Closer, error) {
					locks++
					return f.env.Lock(path)
				}
				env.Facts = func(ctx context.Context, plan serviceinstall.Plan) (HostFacts, error) {
					assertLocked(t)
					builds++
					return f.env.Facts(ctx, plan)
				}
				plannerDrains := 0
				env.Drain = func(ctx context.Context, profile hostruntime.Profile) error {
					assertLocked(t)
					if plannerDrains < builds {
						plannerDrains++
					} else {
						drains++
					}
					return f.env.Drain(ctx, profile)
				}
				got, err = previewOrdinaryInventoryIn(ctx, env, in, signed, review, observed, q.OldGeneration, receipt)
				if locks != 1 || builds != 2 || plannerDrains != 2 {
					t.Fatal("expected one lock and two full builds", locks, builds, plannerDrains, err)
				}
				checks = builds - 1
			} else {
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

				got, err = p.reviewOrdinaryInventoryLocked(signed, review, observed, host, q.OldGeneration, receipt, func() bool {
					assertLocked(t)
					checks++
					return name != "failed rebuild"
				})
				assertLocked(t)
				if !slices.Equal(p.unattributed, blockers) {
					t.Fatal("changed planner blockers")
				}
			}
			if name == "stable" {
				if err != nil || !reflect.DeepEqual(got.signed, signed) || !slices.Equal(got.preview.Owners, owners) || got.checkpointSHA256 != sum(checkpoint) || got.requestSHA256 != sum(dvJSON(t, q)) || got.graphSHA256 != graph.SHA256() || reads != 3 || checks != 1 || drains != 3 || len(challenges) != 3 || checkpointReads != 4 {
					t.Fatal("incomplete locked ordinary review", err, reads, checks, drains, checkpointReads)
				}
				return
			}
			if err != errInventoryPreview || !reflect.DeepEqual(got, pairedInventoryReview{}) {
				t.Fatal("expected refusal without evidence")
			}
			wantReads, wantChecks, wantDrains, wantCheckpoint := 1, 0, 1, 1
			switch name {
			case "blocker":
				wantDrains = 0
			case "capacity drift":
				wantReads, wantChecks, wantDrains, wantCheckpoint = 3, 1, 3, 3
			case "failed rebuild", "unit drift":
				wantReads, wantChecks, wantDrains, wantCheckpoint = 3, 1, 2, 3
			case "final checkpoint":
				wantReads, wantChecks, wantDrains, wantCheckpoint = 3, 1, 3, 4
			}
			if reads != wantReads || checks != wantChecks || drains != wantDrains || checkpointReads != wantCheckpoint {
				t.Fatal("unexpected refusal boundary", reads, checks, drains, checkpointReads)
			}
		})
	}
}
