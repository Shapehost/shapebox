//go:build linux && integration && ins01vm

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/release"
)

// The disposable VM owner supplies a protected R1 service plan and an
// independently reviewed pair. No signing material or node credentials are
// needed here. The test never controls systemd or writes installed paths.
const ins01DrainedForms = "/root/ins01vm/forms"

// These selectors affect only the stopped-workspace measurement. They do
// not change the releases accepted by the installed upgrade writer.
type drainedPair struct {
	from, to       string
	source, target string
}

func drainedSelection(mode string) (drainedPair, bool) {
	const (
		ci4 = "40f7d005940b4f5af11bda1d2874cc4837237303"
		ci5 = "77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7"
		ci6 = "a7a317deaa4f16678542f3f1f9b9594decbfbb0c"
	)
	switch mode {
	case "disposable-helper-v1":
		return drainedPair{from: ins01R1, to: ins01R2}, true
	case "disposable-helper-ci5-v1":
		return drainedPair{"v0.0.0-ci.4", "v0.0.0-ci.5", ci4, ci5}, true
	case "disposable-helper-ci6-v1":
		return drainedPair{"v0.0.0-ci.5", "v0.0.0-ci.6", ci5, ci6}, true
	default:
		return drainedPair{}, false
	}
}

func (d drainedPair) matches(r ins01PairReview) bool {
	return d.from != "" && d.to != "" && r.PreviousRelease == d.from && r.CPRelease == d.to &&
		(d.target == "" || d.source == r.R1.Source && d.target == r.R2.Source)
}

func TestDrainedPairSelection(t *testing.T) {
	legacy, ok := drainedSelection("disposable-helper-v1")
	if !ok || !legacy.matches(ins01PairReview{PreviousRelease: ins01R1, CPRelease: ins01R2}) {
		t.Fatal("original selection changed")
	}
	for _, mode := range []string{"", "disposable-helper-ci4-v1", "disposable-helper-ci5-v1 "} {
		if d, ok := drainedSelection(mode); ok || d.matches(ins01PairReview{}) {
			t.Fatal("accepted invalid selection")
		}
	}
	for _, mode := range []string{"disposable-helper-ci5-v1", "disposable-helper-ci6-v1"} {
		d, ok := drainedSelection(mode)
		r := ins01PairReview{PreviousRelease: d.from, CPRelease: d.to}
		r.R1.Source, r.R2.Source = d.source, d.target
		if !ok || d.source == d.target || len(d.source) != 40 || len(d.target) != 40 || !d.matches(r) {
			t.Fatal("unexpected signed pair")
		}
		for _, change := range []func(*ins01PairReview){
			func(r *ins01PairReview) { r.PreviousRelease = d.to },
			func(r *ins01PairReview) { r.CPRelease = d.from },
			func(r *ins01PairReview) { r.R1.Source = d.target },
			func(r *ins01PairReview) { r.R2.Source = d.source },
		} {
			bad := r
			change(&bad)
			if d.matches(bad) {
				t.Fatal("accepted a different test release")
			}
		}
	}
}

func ins01DrainedInputs(t *testing.T, ctx context.Context) (Plan, ins01PairReview, string) {
	t.Helper()
	vm := exec.CommandContext(ctx, "/usr/bin/systemd-detect-virt", "--vm", "--quiet")
	vm.Env = []string{}
	pair, selected := drainedSelection(os.Getenv("SHAPEBOX_INS01_DRAINED_VM"))
	if os.Geteuid() != 0 || os.Getegid() != 0 || !selected || vm.Run() != nil {
		t.Fatal("requires explicit disposable root systemd VM")
	}
	p, err := LoadPlan(os.Getenv("SHAPEBOX_INS01_R1_PLAN"))
	boot, berr := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil || berr != nil || p.Snapshot.BootID != boot || p.Digest != os.Getenv("SHAPEBOX_INS01_R1_PLAN_SHA256") ||
		p.Forwarding != nil || p.Publication != nil || !p.AutomaticQualification || p.SmokeProfile == nil || p.RuntimeTrust == nil ||
		p.Config.Runtime == nil || p.Config.Runtime.QualificationReserve == nil || p.Config.ResourceEnvelope {
		t.Fatal("inconsistent fixture plan")
	}
	profile, pin, err := hostruntime.LoadProfileWithDigest(ctx, p.SmokeProfile.Path)
	if err != nil || pin != p.SmokeProfile.SHA256 || !profile.RestrictedNetwork || rootPath(profile.Workspace, true) != nil {
		t.Fatal("fixture profile changed")
	}
	raw, err := readPinned(Pin{ins01PairDir + "/review.json", os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")}, maxJSON)
	var r ins01PairReview
	if err != nil || !bytes.HasSuffix(raw, []byte("\n")) || !canonicalUpgradeRecord(strings.TrimSuffix(string(raw), "\n"), &r) ||
		!pair.matches(r) || r.CPSchemaVersion != 118 || r.MinSecurityEpoch != 0 ||
		p.Agent.SHA256 != r.R1.Agent || r.R1.Agent == r.R2.Agent || r.R1.Source == r.R2.Source {
		t.Fatal("unexpected signed pair")
	}
	return p, r, profile.Workspace
}

func drainedArchive(t *testing.T, r ins01PairReview, version string) upgradeReleaseArchive {
	t.Helper()
	key, err := release.ReadTrustedKey(ins01PairDir + "/publisher.pem")
	if err != nil || release.KeyID(key) != r.Publisher || (version != r.PreviousRelease && version != r.CPRelease) {
		t.Fatal("wrong test release")
	}
	base := ins01PairDir + "/" + ins01PairBase(version)
	return upgradeReleaseArchive{Manifest: base + ".manifest.json", Signature: base + ".manifest.sig", Archive: base + ".tar.gz", Key: key}
}

// Render only the helper side of each version to an exclusive guest scratch
// directory. The VM owner verifies both complete archives before any launch.
func TestINS01VMDrainedForms(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	p, r, workspace := ins01DrainedInputs(t, ctx)
	if entries, err := os.ReadDir(workspace); err != nil || len(entries) != 0 {
		t.Fatal("fixture requires an empty workspace")
	}
	for _, path := range []string{configRoot, releaseRoot, unitPath(nodeUnitName), unitPath(helperUnitName), ins01DrainedForms} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("fixture path already occupied")
		}
	}
	a := drainedArchive(t, r, r.CPRelease)
	m, compat, pins, err := release.VerifyWithDigests(ctx, a.Manifest, a.Signature, a.Archive, a.Key, release.Expectation{
		Version: r.CPRelease, OS: "linux", Arch: "amd64", MinSecurityEpoch: r.MinSecurityEpoch,
		ExpectedArchiveSHA256: r.R2.Archive, ExpectedSourceCommit: r.R2.Source,
	})
	entry, ok := release.UpgradeNodeAgent(m, compat, r.CPSchemaVersion)
	if err != nil || !ok || compat == nil || entry.SHA256 != r.R2.Agent || compat.SHA256 != r.R2.Compat ||
		pins.ManifestSHA256 != r.R2.Manifest || pins.SignatureSHA256 != r.R2.Signature {
		t.Fatal("candidate verification failed")
	}
	if pair, _ := drainedSelection(os.Getenv("SHAPEBOX_INS01_DRAINED_VM")); pair.target != "" &&
		(compat.Record.HelperStartWritesState || compat.Record.NodeRollbackFloor != r.PreviousRelease) {
		t.Fatal("unexpected candidate startup declaration or rollback floor")
	}
	target, ok := upgradedPlan(p, m)
	if !ok || !bytes.Equal(helperConfigBytes(p), helperConfigBytes(target)) {
		t.Fatal("helper configuration changed")
	}
	plan, err := PlanFileBytes(p)
	pre, perr := readPinned(p.HelperPreflight, maxJSON)
	from, to, ok := upgradedPreflights(p, target, upgradeInitialInstall{Plan: string(plan), HelperPreflight: string(pre)})
	if err != nil || perr != nil || !ok || rootPath("/root/ins01vm", true) != nil || os.Mkdir(ins01DrainedForms, 0700) != nil {
		t.Fatal("cannot create private helper fixture")
	}
	for name, body := range map[string][]byte{
		"r1.service": []byte(p.HelperUnit), "r2.service": []byte(target.HelperUnit),
		"r1-preflight.json": from, "r2-preflight.json": to, "helper.json": helperConfigBytes(p),
	} {
		f, err := os.OpenFile(ins01DrainedForms+"/"+name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("exclusive fixture creation failed")
		}
		_, err = f.Write(body)
		if f.Close() != nil || err != nil {
			t.Fatal("fixture write failed")
		}
	}
}

func drainedMeasurement(t *testing.T, name string) [32]byte {
	t.Helper()
	raw := os.Getenv("SHAPEBOX_INS01_" + name)
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != 32 || !validHash(raw) {
		t.Fatal("invalid independent workspace measurement")
	}
	return [32]byte(b)
}

// Run once at each externally verified boundary. The owner checks that no
// tenant or node exists, verifies the unit, issues a node-UID metrics request
// and verifies a successful stop. A single sample cannot prove a transition.
func TestINS01VMDrainedSample(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	p, r, workspace := ins01DrainedInputs(t, ctx)
	version := os.Getenv("SHAPEBOX_INS01_HELPER_RELEASE")
	a := drainedArchive(t, r, version)
	pins := r.R1
	if version == r.CPRelease {
		pins = r.R2
	}
	path := releaseRoot + "/releases/" + pins.Agent + "/node-agent"
	agent, err := readPinned(Pin{path, pins.Agent}, 512<<20)
	if err != nil {
		t.Fatal("fixture binary differs from signed pin")
	}
	checkAbsent := func() {
		for _, path := range []string{"/run/shapebox-helper/helper.sock", "/run/shapebox-helper/recovery.sock", "/sys/fs/cgroup" + helperMemoryCgroup} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("helper still present")
			}
		}
	}
	phase := os.Getenv("SHAPEBOX_INS01_SAMPLE")
	var confirm func()
	switch phase {
	case "BEFORE", "AFTER":
		checkAbsent()
		confirm = checkAbsent
	case "SERVING":
		pid, err := strconv.Atoi(os.Getenv("SHAPEBOX_INS01_HELPER_PID"))
		if err != nil || pid <= 1 {
			t.Fatal("invalid fixture PID")
		}
		dir, err := os.Open(releaseRoot + "/releases")
		if err != nil {
			t.Fatal("cannot read releases")
		}
		defer dir.Close()
		raw, err := showRunningUpgradeUnit(ctx, helperUnitName)
		unit, uerr := parseUpgradeUnitState(raw, helperUnitName, true)
		process, perr := observeUpgradeHelper(ctx, int(dir.Fd()), pid, pins.Agent)
		if err != nil || uerr != nil || perr != nil || unit.MainPID != pid || !unit.validInvocation() || !process.pinned() || pinActiveHelper(ctx, unit) != nil {
			t.Fatal("unverified running helper")
		}
		fleet, err := hostruntime.PinFleetHandoff(p.Config.Runtime.Capacity)
		if err != nil {
			t.Fatal("cannot pin fleet")
		}
		defer func() {
			if fleet.Close() != nil {
				t.Fatal("cannot close fleet pin")
			}
		}()
		confirm = func() {
			if !rollbackRootMatches(dir, releaseRoot+"/releases") || !process.holdsFleet(ctx, fleet.HeldBy) ||
				!fleet.Intact() || pinActiveHelper(ctx, unit) != nil {
				t.Fatal("helper identity or fleet lock changed")
			}
		}
		confirm()
	default:
		t.Fatal("unknown observation boundary")
	}
	got, err := snapshotHelperWorkspace(workspace)
	if err != nil || got != drainedMeasurement(t, phase) || ctx.Err() != nil {
		t.Fatal("workspace hash mismatch")
	}
	confirm()
	if phase == "AFTER" && checkHelperDeclaration(ctx, a, version, pins.Manifest, r.MinSecurityEpoch, agent,
		drainedMeasurement(t, "BEFORE"), drainedMeasurement(t, "SERVING"), got) != nil {
		t.Fatal("signed declaration disagrees with workspace observations")
	}
}
