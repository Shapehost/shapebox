package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// The inventory reader needs the real /proc/self/fd to reopen O_PATH
// pins. Require the read-only container and private mounts before writing
// any synthetic installed file, then remove only the fixture's paths.
func guardedComposedPaths(t *testing.T, data string) []string {
	t.Helper()
	parentDir := "/root"
	switch os.Getenv("SHAPEBOX_TEST_JOINT_PHASE") {
	case "bootstrap", "command", "first", "second":
		parentDir = "/var/lib"
	case "":
		// The ordinary joint child has no restart phase. Its DATA mount
		// is separate from the installation file in private /root.
		if os.Getenv("SHAPEBOX_TEST_JOINT_LOCAL") != "" {
			parentDir = "/var/lib"
		}
	default:
		t.Fatal("unexpected joint reviewer phase")
	}
	var root unix.Statfs_t
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		filepath.Dir(data) != parentDir || filepath.Clean(data) != data || !strings.HasPrefix(filepath.Base(data), ".reboot-inventory-") {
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
	return []string{"/etc/systemd", "/etc/source", serviceinstall.TeardownConfigRoot, serviceinstall.TeardownReleaseRoot, serviceinstall.TeardownMountTarget}
}

func guardComposedInstall(t *testing.T, data string, checkpointInputs bool) {
	t.Helper()
	paths := guardedComposedPaths(t, data)
	for _, p := range paths {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("requires fresh fixture path", p)
		}
	}
	entries, err := os.ReadDir(data)
	// The warm fixture leaves the source files used by the checkpoint
	// store outside the runtime tree. Never open or clean them in the child.
	if checkpointInputs {
		if err != nil || len(entries) != 2 || entries[0].Name() != "publication-inputs" || !entries[0].IsDir() {
			t.Fatal("missing warm fixture inputs")
		}
		entries = entries[1:]
	}
	if err != nil || len(entries) != 1 || entries[0].Name() != "runtime" || !entries[0].IsDir() {
		t.Fatal("requires fresh DATA fixture")
	}
	// The paired fixture spans multiple processes. Its private mounts disappear
	// with the disposable container, even if the second review fails.
	switch os.Getenv("SHAPEBOX_TEST_JOINT_PHASE") {
	case "bootstrap", "first":
		return
	}
	t.Cleanup(func() {
		for _, p := range paths {
			if err := os.RemoveAll(p); err != nil {
				t.Error(err)
			}
		}
	})
}

func composedInstall(t *testing.T, q hostruntime.RecoveryInventoryRequest, public string, checkpointInputs bool) *fixture {
	t.Helper()
	f := completeComposedInstall(t, q, public, checkpointInputs, nil)
	f.enroll(q.NodeID)
	return f
}

func completeComposedInstall(t *testing.T, q hostruntime.RecoveryInventoryRequest, public string, checkpointInputs bool, configure func(*fixture)) *fixture {
	t.Helper()
	f := newFixtureAt(t, fixtureOptions{workspace: true, checkpointInputs: checkpointInputs}, "/", q.Root.AllowedParent.Path)
	if configure != nil {
		configure(f)
	}
	f.profile = dvJSON(t, q.FleetProfile)
	f.trust = dvJSON(t, map[string]string{"node_id": q.NodeID, "public_key": public})
	f.write(f.ip.SmokeProfile.Path, f.profile, 0600, 0, 0)
	f.ip.SmokeProfile.SHA256 = sum(f.profile)
	f.ip.RuntimeTrust = &serviceinstall.Pin{Path: "/etc/source/trust.json", SHA256: sum(f.trust)}
	f.write(f.ip.RuntimeTrust.Path, f.trust, 0600, 0, 0)
	f.ip.Config.Runtime = &serviceinstall.RuntimeConfig{TrustFile: f.ip.RuntimeTrust.Path, Capacity: q.FleetLimits}
	mount, err := statxMountID(unix.AT_FDCWD, q.Root.AllowedParent.Path)
	if err != nil {
		t.Fatal(err)
	}
	f.ip.Snapshot.MountID = strconv.FormatUint(mount, 10)
	f.ip.Snapshot.MachineIDHash = q.OldGeneration.MachineIDHash
	f.ip = serviceinstall.SealPlan(f.ip)
	if err := serviceinstall.ValidatePlan(f.ip); err != nil {
		t.Fatal(err)
	}
	f.complete()
	f.live(func(h *liveHost) {
		h.MachineIDHash = f.ip.Snapshot.MachineIDHash
		h.MountID = f.ip.Snapshot.MountID
	})
	f.env.Mounts = ProductionEnvironment().Mounts
	f.env.Lock = ProductionEnvironment().Lock
	f.env.Drain = serviceinstall.VerifyRuntimeWorkspaceDrained

	return f
}

// Observe the original blocked plan, compare under its own lock, then
// rebuild separately to verify that no inventory exception was installed.
func comparePairedInstallation(t *testing.T, ctx context.Context, f *fixture, q hostruntime.RecoveryInventoryRequest, decision Decision, local inventoryObservation, claims inventoryClaims, public, graphDigest string) {
	t.Helper()
	in := Input{InstallPlan: f.ip, InstallPlanFileSHA256: sum(dvJSON(t, f.ip)), Decision: &decision, DecisionSHA256: sum(local.Decision)}
	ws := q.FleetProfile.Workspace
	blockers := []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}, {Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}}
	before, err := Build(ctx, f.env, in)
	if err != nil || before.Applicable || !slices.Equal(before.Unattributed, blockers) {
		t.Fatal("wrong paired baseline", err, before.Unattributed)
	}
	other, err := os.Open(q.Root.AllowedParent.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	selection := inventoryQualification{QualificationChallengeID: claims.QualificationChallengeID, ExecutionPublicKey: public}
	cases := []string{"stable", "signed fork omitted", "unit drift", "installed profile drift during repeat"}
	if len(claims.Paired.Restores) == 2 {
		cases = append(cases, "reordered restores", "crossed snapshot bindings")
	}
	for _, name := range append(cases, "stable after restoration") {
		t.Run(name, func(t *testing.T) {
			locked := func() {
				t.Helper()
				if unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("lost DATA lock")
				}
			}
			candidate := claims
			proofs := *claims.Paired
			proofs.Restores = slices.Clone(proofs.Restores)
			candidate.Paired = &proofs
			switch name {
			case "signed fork omitted":
				proofs.Restores = proofs.Restores[:len(proofs.Restores)-1]
			case "reordered restores":
				// SQL groups by snapshot. Local enumeration may order forks differently.
				slices.Reverse(proofs.Restores)
			case "crossed snapshot bindings":
				// Both pairs share a project. Swap complete snapshot references
				// while keeping both fork command identities and all four owners.
				a, b := &proofs.Restores[0], &proofs.Restores[1]
				a.SnapshotID, b.SnapshotID = b.SnapshotID, a.SnapshotID
				a.ManifestSHA256, b.ManifestSHA256 = b.ManifestSHA256, a.ManifestSHA256
				index, ok := pairedIndex(proofs, q.Owners)
				if !ok || len(q.Owners) != 4 || a.SnapshotID == b.SnapshotID || !slices.Equal(index.journalOwners(q.Owners), q.Owners) {
					t.Fatal("expected a structurally valid crossing with unchanged journal owners")
				}
			}
			raw := dvJSON(t, candidate)
			signed := inventoryExport{Body: raw, Signature: ed25519.Sign(key, raw)}
			authority := inventoryAuthority{
				Qualification: selection, PublicKey: key.Public().(ed25519.PublicKey), Actor: claims.Actor,
				PlatformAdmin: true, NodeID: q.NodeID, InstallPlanSHA256: f.ip.Digest,
				Challenge: claims.Challenge, Snapshot: claims.Snapshot, ExportSHA256: sum(raw),
			}
			locks, builds, drains, reads, checks := 0, 0, 0, 0, 0
			env := f.env
			env.Lock = func(path string) (io.Closer, error) { locks++; return f.env.Lock(path) }
			env.Facts = func(ctx context.Context, ip serviceinstall.Plan) (HostFacts, error) {
				locked()
				builds++
				return f.env.Facts(ctx, ip)
			}
			env.Drain = func(ctx context.Context, profile hostruntime.Profile) error {
				locked()
				drains++
				return f.env.Drain(ctx, profile)
			}
			original := f.units[serviceinstall.NodeUnitName]
			t.Cleanup(func() { f.units[serviceinstall.NodeUnitName] = original })
			review := inventoryReview{observe: func(context.Context) (inventoryAuthority, error) {
				locked()
				reads++
				if name == "unit drift" && reads == 3 {
					unit := original
					unit.UnitFileState = "enabled"
					f.units[serviceinstall.NodeUnitName] = unit
				}
				return authority, nil
			}}
			var result pairedInventoryReview
			plan, err := buildWithLockedReview(ctx, env, in, func(p *planner, host Host, revalidate func() bool) error {
				locked()
				if !slices.Equal(p.unattributed, blockers) || host != before.Host {
					t.Fatal("wrong locked plan")
				}
				pin, e := p.pinPairedRoot(host, ws)
				if e != nil {
					t.Fatal(e)
				}
				defer pin.close()
				observed := local
				observed.Owners, e = pin.journalEvidence(ctx, q.FleetProfile, q.NodeID, selection, claims.QualificationReceiptSHA256)
				if e != nil || !slices.Equal(observed.Owners, local.Owners) {
					t.Fatal("journal mismatch", e)
				}
				result, e = p.reviewPairedInventoryLocked(signed, review, observed, host, func() bool {
					locked()
					checks++
					valid := revalidate()
					if valid != (name != "unit drift") {
						t.Fatal("wrong blocked plan revalidation result", valid)
					}
					return valid
				})
				if name == "installed profile drift during repeat" {
					if e != nil || p.pairedOutput.repeat == nil {
						t.Fatal("missing verified history", e)
					}
					// Leave the matching operator source intact. Change only the
					// disposable installed copy after the real drain succeeds.
					const path = serviceinstall.TeardownConfigRoot + "/smoke-profile.json"
					drain := p.env.Drain
					changed := false
					p.env.Drain = func(ctx context.Context, profile hostruntime.Profile) error {
						if err := drain(ctx, profile); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
							t.Fatal(err)
						}
						changed = true
						return nil
					}
					accepted := p.pairedOutput.repeat()
					p.env.Drain = drain
					// A new walk must refuse before drain, even though the
					// operator source still matches the installation plan.
					retried := p.pairedOutput.repeat()
					if err := os.WriteFile(path, f.profile, 0600); err != nil {
						t.Fatal(err)
					}
					if !changed || accepted || retried || ctx.Err() != nil {
						t.Fatal("wrong installed profile refusal boundary", changed, accepted, retried, ctx.Err())
					}
				}
				locked()
				if !slices.Equal(p.unattributed, blockers) {
					t.Fatal("changed planner blockers")
				}
				return e
			})
			if locks != 1 {
				t.Fatal("wrong lock count", locks)
			}
			if e := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
				t.Fatal("retained lock", e)
			}
			if e := unix.Flock(int(other.Fd()), unix.LOCK_UN); e != nil {
				t.Fatal(e)
			}
			wantReads, wantChecks, wantWalks := 3, 1, 3
			switch name {
			case "signed fork omitted", "crossed snapshot bindings":
				wantReads, wantChecks, wantWalks = 1, 0, 1
			case "unit drift":
				wantWalks = 2
			case "installed profile drift during repeat":
				wantWalks = 4
			}
			if reads != wantReads || checks != wantChecks || builds != 1+wantChecks || drains != builds+wantWalks {
				t.Fatal("unexpected comparison boundary", err, reads, checks, builds, drains)
			}
			if name == "signed fork omitted" || name == "crossed snapshot bindings" || name == "unit drift" {
				if err != errInventoryPreview || !reflect.DeepEqual(plan, Plan{}) || !reflect.DeepEqual(result, pairedInventoryReview{}) {
					t.Fatal("refusal exposed evidence", err)
				}
			} else if err != nil || !reflect.DeepEqual(plan, before) || !reflect.DeepEqual(result.signed, signed) ||
				result.preview.Version != 2 || !slices.Equal(result.preview.Owners, q.Owners) || result.preview.ExportSHA256 != sum(raw) ||
				result.requestSHA256 != sum(dvJSON(t, q)) || result.graphSHA256 != graphDigest || result.checkpointSHA256 != "" {
				t.Fatal("paired review mismatch", err)
			}
			f.units[serviceinstall.NodeUnitName] = original
			after, e := Build(ctx, f.env, in)
			if e != nil || !reflect.DeepEqual(after, before) {
				t.Fatal("blocked plan changed after review", e, after.Unattributed)
			}
		})
	}
}
