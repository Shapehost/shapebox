package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"runtime"
	"strconv"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Hash the original tuple, even if a later boot renumbered the mount or
// device. Live checks below still compare both numbers within a single boot.
func originalDataDigest(ip serviceinstall.Plan, live Host) ([32]byte, bool) {
	s := ip.Snapshot
	original := Host{MachineIDHash: s.MachineIDHash, BootID: s.BootID, Hostname: live.Hostname, DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID, FilesystemUUID: s.FilesystemUUID}
	if !retainedWitnessHost(original) || !retainedWitnessHost(live) || s.DataDir != ip.Config.Installer.DataDir || live.DataDir != s.DataDir ||
		installer.CompareDataIdentity(s.DataIdentity(), live.dataIdentity()) != "" {
		return [32]byte{}, false
	}
	raw, err := json.Marshal(struct {
		Path     string
		Identity installer.DataIdentity
	}{s.DataDir, s.DataIdentity()})
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(append([]byte("shapebox/installation-data/v1\x00"), raw...)), true
}

// The planner owns the exclusive DATA descriptor. Check a fresh open and
// the descriptor on both sides of the final locked reconstruction.
func (p *planner) installationLockMatches(host Host) bool {
	return p.layout.DataDir == host.DataDir && p.installationLockHeld(&host)
}

// Before any host callbacks, verify the caller's lock against the named
// directory. Once host facts are available, also compare the observed pins.
func (p *planner) installationLockHeld(host *Host) bool {
	if !checkpointLive(p.ctx) || p.env.heldData == nil {
		return false
	}
	named, err := p.fs.openDir(p.layout.DataDir)
	if err != nil {
		return false
	}
	defer unix.Close(named)
	defer runtime.KeepAlive(p.env.heldData)
	defer runtime.KeepAlive(p.env.comparisonPin)
	fd := int(p.env.heldData.Fd())
	mount, e := statxMountID(fd, "")
	other, e2 := statxMountID(named, "")
	held, ok := pairedRootComponent(fd, p.layout.DataDir)
	live, found := pairedRootComponent(named, p.layout.DataDir)
	return e == nil && e2 == nil && mount == other &&
		ok && found && held == live && held.Mode == 0700 && held.UID == 0 && held.GID == 0 &&
		(host == nil || strconv.FormatUint(mount, 10) == host.MountID && held.Identity.Device == host.DataDevice && held.Identity.Inode == host.DataInode) &&
		fsidentity.ExclusiveFlockHeld(fd, held.Identity.Inode) &&
		(p.env.comparisonPin == nil || fsidentity.ExclusiveFlockHeld(int(p.env.comparisonPin.Fd()), held.Identity.Inode))
}

// Only for the ordinary planner callback. Never issue an applicable plan,
// consume approvals, or infer enrollment ownership from the local node ID.
func (p *planner) compareOriginalInstallation(raw []byte, expected installationObservation, host Host, revalidate func() bool) (teardownproof.Installation, bool) {
	if revalidate == nil || p.installation != expected.Journal || p.shape != ShapeComplete || p.cp.Enrollment != EnrollmentEnrolled || p.cp.Binding != BindingDecisionRecord ||
		p.cp.NodeID == "" || p.cp.NodeID != expected.NodeID || p.workload != WorkloadTeardownCompleted || len(p.unattributed) != 0 ||
		expected.Journal.Shape != ShapeComplete || expected.Journal.PlanDigest != p.ip.Digest || len(raw) > maxConfigFile ||
		FileSHA256(raw) != expected.Journal.InstallPlanFileSHA256 {
		return teardownproof.Installation{}, false
	}
	canonical, err := json.MarshalIndent(p.ip, "", "  ")
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return teardownproof.Installation{}, false
	}
	digest, ok := originalDataDigest(p.ip, host)
	if !ok || digest != expected.DataIdentity || !p.installationLockMatches(host) {
		return teardownproof.Installation{}, false
	}
	read := func() bool {
		scratch := planner{ip: p.ip, fs: p.fs, env: p.env, layout: p.layout, objects: map[string]Object{}}
		got, err := scratch.readJournal()
		got.InstallPlanFileSHA256 = FileSHA256(raw)
		return err == nil && got == expected.Journal
	}
	if !read() || !revalidate() || !p.installationLockMatches(host) || !read() || !p.installationLockMatches(host) || !checkpointLive(p.ctx) {
		return teardownproof.Installation{}, false
	}
	return expected.localInstallation(), true
}

// Project only the installation fields independently checked under DATA.
func (expected installationObservation) localInstallation() teardownproof.Installation {
	j := expected.Journal
	return teardownproof.Installation{NodeID: expected.NodeID, PlanDigest: j.PlanDigest, PlanFile: j.InstallPlanFileSHA256, Intent: j.IntentSHA256, Complete: j.CompleteSHA256, DataIdentity: expected.DataIdentity}
}
