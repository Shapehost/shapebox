package m3teardown

// The accept-loss route of the post-reset shape w3pp-e4-cold (runbook "M-C
// post-reset route", "Accept-loss route (30 November)").
//
// MC-R r2 (29 November) stopped at MC-R.4: the attach route's log check
// refused the lab XFS (tail 78163 head 78167 DIRTY, 2 transactions, one
// superblock item and one INO: item past the tail), so its norecovery view
// would have missed one inode change. The runbook's rule "r4 and the lab
// filesystem", "After a reboot (escalation only)", admits removing the image
// then only if "a separate reviewed decision accepts losing it". The user
// gave that decision on 30 November ("Accept losing it"; recorded by the
// coordinator, its SHA-256 the input LOSS_DECISION_SHA). So for the shape
// whose ColdForm sets AcceptLoss, r4:
//
//   - never runs losetup, mount or xfs_logprint, and archives nothing from
//     the image: plan requires no loop device holding it, nothing mounted at
//     or below the mount point, no persistent mount record, the mount point
//     the empty root 0700 directory on the data XFS, and binds the image's
//     path and stat identity (device, inode, owner, mode, size) with the
//     statement that its contents are not archived and the decision digest
//     (LossManifest);
//   - keeps everything else of w3pp-e4-cold: the CP rows first
//     (coldPreAttach), the revoked node in the CP, the never-started units,
//     the accepted boot, the post-reboot forwarding check, the dump and then
//     the drop (M5-H8), the stage handling, the archive of every installation
//     path outside the image;
//   - replaces what only the image held. The forwarding journal
//     (service-network/<installation boot>) is in the image, so the
//     forwarding check takes the recorded pre-preparation state from the
//     reviewed service plan (InputEtc/service-plan.json, on the root ext4,
//     its bytes pinned by ServicePlanPrefix) instead of the journal's intent
//     (serviceinstall.VerifyIPv4ForwardingNotPreparedAfterRebootFromPlan).
//     The installer's completion receipt (service-install/complete.json) is
//     in the image, so every installed file is bound to the bytes the same
//     plan fixes (serviceinstall.TeardownLayoutOf, the CKP-02 planner's
//     view, which TestTeardownLayoutAgreesWithReplay pins to replay). The
//     workspace drain reads the workspace in the image, so plan and 03 run
//     only its runtime half (no process in the runtime cgroups, no owned
//     network namespace: serviceinstall.VerifyForwardingRuntimeResidueAbsent)
//     with the full network absence; revoked.json is in the image, so the
//     revocation rests on the CP's Revoked row alone (revoked_marker false);
//   - re-checks the image's identity at every guarded step until 09d, and
//     at 09d removes it only after the database dump is re-verified on disk
//     against its 07 record and the drop (08) is journaled.
//
// Every refusal precedes any change on lab02: plan changes nothing but its
// own manifest, and apply's guards run before each step changes anything.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// lossDecisionSHA256 is the SHA-256 of the coordinator's record of the user's
// loss decision (AcceptLoss); Use clears it.
var lossDecisionSHA256 string

// coldLoss reports whether the selected shape is the accept-loss route.
func coldLoss() bool {
	c := coldForm()
	return c != nil && c.AcceptLoss
}

// TakesLossDecision reports whether plan and apply of the selected
// installation take the loss decision digest: exactly the accept-loss route
// of a post-reset shape. As TakesAcceptedBoot, it is the one rule for
// AcceptLoss (which refuses the digest whenever it is false) and for
// lab-m5-teardown's required flags.
func TakesLossDecision() bool { return coldLoss() }

// AcceptLoss records the SHA-256 of the recorded loss decision for the
// selected installation's accept-loss route. It refuses for every shape
// without that route (the success path, w3c-f4, w5-i2, w3pp-e4, w5ppp-i5 and
// the attach route of the post-reset shape; TakesLossDecision), a digest
// that is not 64 lowercase hex digits, and a second, different digest.
func AcceptLoss(decisionSHA256 string) error {
	if selected == nil {
		return errors.New("no installation selected")
	}
	if !TakesLossDecision() {
		name := "the success path"
		if a := m5Abandon(); a != nil {
			name = "abandon shape " + a.Name
			if a.Cold != nil {
				name += " (its read-only attach route)"
			}
		}
		return fmt.Errorf("refusing: a loss decision is an input of the accept-loss route of the post-reset shape only; %s archives the lab filesystem before removing it", name)
	}
	if !hexPin.MatchString(decisionSHA256) {
		return errors.New("refusing: the loss decision digest must be the SHA-256 (64 lowercase hex digits) of the recorded decision")
	}
	if lossDecisionSHA256 != "" && lossDecisionSHA256 != decisionSHA256 {
		return errors.New("refusing: another loss decision is already recorded for this run")
	}
	lossDecisionSHA256 = decisionSHA256
	return nil
}

// LossManifest is what the accept-loss route binds instead of an attach: the
// image it removes without reading, and why.
type LossManifest struct {
	Image string `json:"image"`
	// Stat is the image's identity at plan (kind, device, inode, owner,
	// mode, size; the image is never opened). 09d removes only this inode.
	Stat Record `json:"image_stat"`
	// CtimeNs and MtimeNs are its status-change and modification times
	// (ns): a removed and re-created file has a new ctime even when the
	// filesystem reuses its inode number.
	CtimeNs        int64  `json:"image_ctime_ns"`
	MtimeNs        int64  `json:"image_mtime_ns"`
	NotArchived    string `json:"not_archived"`
	DecisionSHA256 string `json:"loss_decision_sha256"`
}

// lossStatement is the manifest's statement of what is not archived.
func lossStatement() string {
	return fmt.Sprintf("the contents of %s (the lab XFS: installer journal, node state with revoked.json, forwarding journal, runtime workspace with the abandoned owner, its retained intent and the dead jail) are deliberately not archived, attached, mounted or read: the user's reviewed decision of 30 November accepts losing them (runbook \"r4 and the lab filesystem\", \"After a reboot (escalation only)\": \"or a separate reviewed decision accepts losing it\"); everything outside the image is archived", m5().Image)
}

// coldLossPlan is plan's lab check on the accept-loss route: nothing
// attached or mounted, and the image bound by stat only.
func (e *Env) coldLossPlan(ctx context.Context) (*ColdManifest, error) {
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	st, err := h.LabFS(ctx)
	if err != nil {
		return nil, err
	}
	if len(st.Mounts) != 0 || len(st.Nested) != 0 || len(st.LoopsForImage) != 0 || st.LoopBacking == m5().Image || len(st.Persistent) != 0 {
		b, _ := json.Marshal(st)
		return nil, fmt.Errorf("refusing: the accept-loss route removes the lab image unattached; it must find no loop device holding it and nothing mounted at %s: %s", labMount(), b)
	}
	if !coldDataMountOK(st) {
		b, _ := json.Marshal(st.DataMount)
		return nil, fmt.Errorf("refusing: the data XFS is not one rw XFS mount of %s: %s", m5().SharedSource, b)
	}
	img, dir, err := e.m5ImageRecords()
	if err != nil {
		return nil, err
	}
	ctime, mtime, err := e.imageTimes()
	if err != nil {
		return nil, err
	}
	mp, err := e.inventoryRoot(labMount())
	if err != nil {
		return nil, err
	}
	names, err := readNames(e.path(labMount()))
	if err != nil {
		return nil, err
	}
	if mp.Kind != "dir" || mp.UID != e.RootUID || mp.Mode != 0o700 || mp.Device != dir.Device || len(names) != 0 {
		return nil, fmt.Errorf("refusing: the lab mount point %s is not the empty root 0700 directory on the data XFS (%d entries)", labMount(), len(names))
	}
	return &ColdManifest{BootID: runBootID(), BootAcceptanceSHA256: acceptedBootSHA256, InstallBootID: BootID, DataMount: st.DataMount, MountPoint: mp, HeldClaim: coldForm().HeldClaim,
		Loss: &LossManifest{Image: m5().Image, Stat: img, CtimeNs: ctime, MtimeNs: mtime, NotArchived: lossStatement(), DecisionSHA256: lossDecisionSHA256}}, nil
}

// m5CheckLossStack is m5CheckColdStack for the accept-loss route (plan and
// every guard before 09d): still nothing attached or mounted, the data XFS
// as planned.
func m5CheckLossStack(st LabFSState, c *ColdManifest) error {
	if len(st.Mounts) != 0 || len(st.Nested) != 0 {
		return fmt.Errorf("something is mounted at or below %s: the accept-loss route mounts nothing", labMount())
	}
	if len(st.LoopsForImage) != 0 || st.LoopBacking == m5().Image {
		return fmt.Errorf("a loop device holds the lab image (%v): the accept-loss route attaches nothing", st.LoopsForImage)
	}
	if !coldDataMountOK(st) || !reflect.DeepEqual(st.DataMount, c.DataMount) {
		return errors.New("the data XFS is not one rw mount of the shared source at its planned mount ID and device")
	}
	if len(st.Persistent) != 0 {
		return fmt.Errorf("a persistent mount record names the lab filesystem: %v", st.Persistent)
	}
	return nil
}

// lossConsistent is coldConsistent for the accept-loss route.
func lossConsistent(x *M5Manifest) bool {
	c, b := coldForm(), x.Cold
	l := b.Loss
	if acceptedBoot == "" || b.BootID != acceptedBoot || !hexPin.MatchString(b.BootAcceptanceSHA256) || b.BootAcceptanceSHA256 != acceptedBootSHA256 || b.InstallBootID != BootID ||
		b.LoopDevice != "" || b.MountOptions != "" || !reflect.DeepEqual(b.Mount, LabMount{}) || !reflect.DeepEqual(x.LabMount, LabMount{}) || b.Log != (LabLog{}) ||
		!reflect.DeepEqual(x.DataMount, b.DataMount) || b.DataMount.Source != m5().SharedSource || b.HeldClaim != c.HeldClaim ||
		b.MountPoint.Kind != "dir" || b.MountPoint.Mode != 0o700 || b.MountPoint.Device != x.ImageDir.Device || x.LiveVMM != nil || len(b.Units) != len(coldUnits) || !runSSHDBound(b.RunSSHD) {
		return false
	}
	if l.Image != m5().Image || l.Stat != x.Image || l.Stat.Kind != "file" || l.Stat.Size != m5().ImageBytes || l.Stat.Inode == 0 || l.CtimeNs <= 0 || l.MtimeNs <= 0 || l.Stat.Device != x.ImageDir.Device ||
		l.NotArchived != lossStatement() || lossDecisionSHA256 == "" || !hexPin.MatchString(l.DecisionSHA256) || l.DecisionSHA256 != lossDecisionSHA256 {
		return false
	}
	if !reflect.DeepEqual(x.LabFS, Inventory{".": b.MountPoint}) {
		return false
	}
	for _, u := range coldUnits {
		if d, ok := b.Units[u]; !ok || !neverStarted(d) {
			return false
		}
	}
	var s struct {
		BootID string `json:"boot_id"`
	}
	return json.Unmarshal(b.Forwarding, &s) == nil && s.BootID == acceptedBoot
}

// lossImageGuard re-checks, before every guarded step until 09d has begun,
// that the image is still the planned inode.
func (e *Env) lossImageGuard(m *Manifest, sha string) error {
	if m.M5 == nil || m.M5.Cold == nil || m.M5.Cold.Loss == nil {
		return nil
	}
	if removing, _, err := e.readStep(stepLabImage, "intent", sha); err != nil || removing {
		return err
	}
	img, _, err := e.stat(m5().Image)
	if err != nil {
		return fmt.Errorf("the lab image is not the planned inode: %w", err)
	}
	return e.lossImageIs(img, m.M5.Cold.Loss)
}

// imageTimes reads the lab image's ctime and mtime (never opening it).
func (e *Env) imageTimes() (int64, int64, error) {
	_, fi, err := e.stat(m5().Image)
	if err != nil {
		return 0, 0, err
	}
	return fileTimes(fi)
}

// lossImageIs requires img and the image's times to be the planned ones.
func (e *Env) lossImageIs(img Record, l *LossManifest) error {
	ctime, mtime, err := e.imageTimes()
	if err != nil {
		return fmt.Errorf("the lab image is not the planned inode: %w", err)
	}
	if img != l.Stat || ctime != l.CtimeNs || mtime != l.MtimeNs {
		return fmt.Errorf("refusing: the lab image is not the planned inode (planned %d:%d %d bytes ctime %d, now %d:%d %d bytes ctime %d); its identity changed since plan", l.Stat.Device, l.Stat.Inode, l.Stat.Size, l.CtimeNs, img.Device, img.Inode, img.Size, ctime)
	}
	return nil
}

// lossDumpVerified is 09d's precondition on the accept-loss route: the
// dump's 07 record exists, the drop (08) is journaled after it, and the dump
// file on disk is still exactly the recorded, verified one (root 0400, the
// recorded size and SHA-256).
func (e *Env) lossDumpVerified(sha string) error {
	ok, detail, err := e.readStep(stepDump, "done", sha)
	if err != nil {
		return err
	}
	var d DumpRecord
	if !ok || json.Unmarshal(detail, &d) != nil || !hexPin.MatchString(d.SHA256) || d.Size <= 0 || d.Tables <= 0 {
		return errors.New("refusing: the database dump is not verified (no complete 07 record): the lab image is removed only after the verified dump")
	}
	r, err := e.fileRecord(StateDir+"/"+dumpName, e.rootOnly())
	if err != nil || r.SHA256 != d.SHA256 || r.Size != d.Size || r.Mode != 0o400 {
		return errors.New("refusing: the database dump on disk is not the verified 07 dump: the lab image is removed only after the verified dump")
	}
	return e.requireDone(sha, stepDatabase)
}

// lossDescription is the allowlist line of the accept-loss route.
func lossDescription() string {
	c := coldForm()
	accepted := "the boot the coordinator accepted in writing (--accepted-boot-id with --boot-acceptance-sha256, the SHA-256 of the written acceptance; none given yet)"
	if acceptedBoot != "" {
		accepted = fmt.Sprintf("the coordinator-accepted boot %s (written acceptance sha256 %s)", acceptedBoot, acceptedBootSHA256)
	}
	decision := "the SHA-256 of the recorded loss decision (--loss-decision-sha256; none given yet)"
	if lossDecisionSHA256 != "" {
		decision = "the recorded loss decision sha256 " + lossDecisionSHA256
	}
	return fmt.Sprintf("binding: ABANDON %s post-reset form, ACCEPT-LOSS route (%s): runs on %s only, both bound in the manifest's m5.cold and given again to apply; never on a retired boot %v (the installation's records keep boot %s); the node, helper and network units inactive/dead and never started on this boot (no exec record), re-checked before every changing step; no live VMM (process guard, network absence and the runtime residue check from plan on); NO losetup, mount or log check: %s is never attached, mounted, read or archived; plan requires no loop device holding it, nothing mounted at %s, no persistent mount record and the mount point the empty root 0700 directory on the data XFS, and binds the image's stat identity, re-checked before every guarded step until 09d removes that inode; the open rows read first; the revocation from the CP's Revoked row (revoked.json is in the image, not read); forwarding: no preparation on this boot, the live IPv4 settings and interface names equal to the reviewed service plan's recorded pre-preparation state of boot %s (the forwarding journal is in the image; no network-recover at 03); the installed files bound to the bytes the service plan fixes (complete.json is in the image); the runtime residue check (no runtime cgroup process, no owned namespace) instead of the workspace drain; 09d only after the verified dump and the drop; no 02q, no 09a archive (recorded as not archived), no 09b or 09c",
		m5Abandon().Name, decision, accepted, retiredBoots, BootID, m5().Image, labMount(), BootID) + fmt.Sprintf("; the dead claim %s and the intent's %d bytes are record values only", c.HeldClaim, c.SuspendIntentBytes)
}

// installLayout is the reviewed service plan's view of the installed files
// (serviceinstall.TeardownLayoutOf), for the accept-loss route's install
// binding.
type installLayout struct {
	Digest  string
	DataDir string
	Files   []serviceinstall.TeardownFile
	// derive re-derives node.json or preflight.json from its pinned source
	// (serviceinstall.DeriveTeardownFile); source names that source and pin.
	derive func(path string, src []byte) ([]byte, error)
	source func(path string) (string, string, bool)
}

// loadInstallLayout decodes the service plan's bytes (strictly, validated)
// into its installed-file layout; tests replace it with the fixture's.
var loadInstallLayout = func(b []byte) (installLayout, error) {
	p, err := serviceinstall.ParsePlan(b)
	if err != nil {
		return installLayout{}, fmt.Errorf("service plan: %w", err)
	}
	l := serviceinstall.TeardownLayoutOf(p)
	return installLayout{Digest: p.Digest, DataDir: l.DataDir, Files: l.Files,
		derive: func(path string, src []byte) ([]byte, error) { return serviceinstall.DeriveTeardownFile(p, path, src) },
		source: func(path string) (string, string, bool) {
			pin, ok := serviceinstall.TeardownSourcePin(p, path)
			return pin.Path, pin.SHA256, ok
		}}, nil
}

// lossDerivedSources are the pinned sources of the two derived installed
// files: the node-prepare inputs on the root ext4.
func lossDerivedSources() map[string]string {
	return map[string]string{ConfigRoot + "/node.json": InputEtc + "/node.json", ConfigRoot + "/preflight.json": InputEtc + "/preflight.json"}
}

// servicePlanPath is the reviewed service plan on the root ext4.
func servicePlanPath() string { return InputEtc + "/service-plan.json" }

// lossInstallFiles binds every installed file to the service plan's bytes
// (the accept-loss route's replacement of the completion receipt): the
// plan's digest is network.json's, its data directory the lab mount; each
// file the plan lists is present in a product entry with the plan's mode and
// the bytes the plan fixes or derives; the secret input is present and
// unhashed. It returns the files bound and helper.json's installed SHA-256.
func (e *Env) lossInstallFiles(m *Manifest, planDigest string) (map[string]bool, string, error) {
	raw, err := e.readSmall(servicePlanPath())
	if err != nil {
		return nil, "", err
	}
	l, err := loadInstallLayout(raw)
	if err != nil {
		return nil, "", err
	}
	if l.Digest != planDigest || l.DataDir != labMount() {
		return nil, "", errors.New("the service plan is not the installation's (its digest is not network.json's plan_sha256, or its data directory is not the lab mount)")
	}
	current := map[string]Record{}
	for _, en := range m.Entries {
		for rel, rec := range en.Inventory {
			current[filepath.Join(en.Source, rel)] = rec
		}
	}
	seen := map[string]bool{}
	for _, f := range l.Files {
		if seen[f.Path] {
			return nil, "", fmt.Errorf("installed file listed twice in the service plan: %s", f.Path)
		}
		seen[f.Path] = true
		inScope := false
		for _, en := range m.Entries {
			if !en.Link && en.Origin == OriginProduct && under(f.Path, en.Source) {
				inScope = true
			}
		}
		if !inScope {
			return nil, "", fmt.Errorf("installed file outside the product allowlist: %s", f.Path)
		}
		cur, ok := current[f.Path]
		if !ok || cur.Kind != "file" || cur.Mode != f.Mode {
			return nil, "", fmt.Errorf("installed file is missing or not the service plan's mode %o: %s", f.Mode, f.Path)
		}
		switch {
		case f.Secret:
			if !unhashedSecretInputs[f.Path] {
				return nil, "", fmt.Errorf("unexpected secret installed file: %s", f.Path)
			}
			m.InstallSecretInputs = append(m.InstallSecretInputs, f.Path)
		case f.Derived:
			// The G3 tool's node-prepare inputs are the only sources: the
			// plan must name exactly them, and only the fixed path is read.
			planned, pin, ok := l.source(f.Path)
			src, fixed := lossDerivedSources()[f.Path]
			if !ok || !fixed || planned != src {
				return nil, "", fmt.Errorf("derived installed file %s has no pinned source in %s", f.Path, InputEtc)
			}
			b, err := e.readSmall(src)
			if err != nil {
				return nil, "", err
			}
			if digest(b) != pin {
				return nil, "", fmt.Errorf("the pinned source of %s changed: %s", f.Path, src)
			}
			want, err := l.derive(f.Path, b)
			if err != nil {
				return nil, "", fmt.Errorf("deriving %s: %w", f.Path, err)
			}
			if cur.SHA256 != digest(want) {
				return nil, "", fmt.Errorf("installed file is not the bytes the service plan derives: %s", f.Path)
			}
		case hexPin.MatchString(f.SHA256):
			if cur.SHA256 != f.SHA256 {
				return nil, "", fmt.Errorf("installed file is not the bytes the service plan fixes: %s", f.Path)
			}
		default:
			return nil, "", fmt.Errorf("the service plan fixes no bytes for installed file %s", f.Path)
		}
	}
	return seen, current[HelperConfig].SHA256, nil
}
