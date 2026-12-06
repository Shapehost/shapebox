package m3teardown

// The post-reset form of the w3pp-e4 abandon shape (runbook M-C "M-C
// post-reset route", w3pp-e4-cold; coordinator decision of 28 November: the
// runbook's default rule under "r4 and the lab filesystem", "After a reboot
// (escalation only)": r4 removes the image only if its plan attaches it
// read-only first and archives what it must).
//
// The lab host hard-reset at 12:10:28Z on 28 November, after M-C r2 had
// stopped at M-C.4 with the node revoked (M5-H7 spent). lab02 came back on
// boot a185ab02-cb3d-4dd0-a176-66f6d902332f (m5-obs-reboot, report PR #798):
// the control plane is up and its database (on the root ext4) unchanged, with
// exactly the M-C r2 rows; the paused VMM died with the old boot; the helper,
// the node agent and the network unit were never started on the new boot (so
// no reboot inventory ran and ip_forward is the boot default 0); and the lab
// XFS image is on the data XFS, fully allocated, with no loop device and no
// mount, so the intent, the capture directory and the jail are not visible.
//
// For the shape that binds a ColdForm (w3pp-e4-cold only) r4 therefore binds:
//
//   - the boot: the teardown runs on the boot the coordinator accepted in
//     writing (AcceptBoot: --accepted-boot-id with the SHA-256 of the
//     written acceptance, --boot-acceptance-sha256), not the installation's
//     BootID (runBootID). The lab host lost power twice on 28 November, so
//     the shape pins no boot: the acceptance is the runbook's recorded
//     runtime decision ("a new boot has been recorded and accepted in
//     writing by the coordinator"), the value must be a canonical boot UUID
//     and not a retired boot (retiredBoots), plan binds both values in
//     m5.cold, and apply takes them again and refuses unless they equal the
//     manifest's. Every installation record keeps BootID (the data-fs
//     receipt, the forwarding journal service-network/<BootID>);
//   - the control plane: the w3pp-e4 open rows exactly (expectedAbandonCP),
//     read before anything is attached, and again by abandonPlan and at 00
//     and 06; the node Revoked (checkControlPlane) with #472's revoked.json
//     in the node state, which plan reads on the read-only mount;
//   - the units: the node, helper and network units each inactive/dead with
//     no exec record on this boot (neverStarted: Result=success, NRestarts=0,
//     no exec code, status, PID or start time), re-checked before every
//     changing step (coldGuard). r4 never starts them, and its own stops of
//     inactive units are no-ops;
//   - no live VMM: the live VMM form is not bound, the process guard and the
//     full network absence hold from plan on, and the jail's special files
//     are probed idle (sockets connect-refused) as for w3c-f4 and w5-i2. The
//     userfaultfd node carries the installation boot's dynamic misc minor,
//     which this boot's /proc/misc cannot vouch for: it is admitted as the
//     product's reboot inventory admits it (major 10, any minor,
//     reboot_nonregular.go's observed_dynamic_minor_unverified), recorded in
//     the manifest, and inert on the nodev mount;
//   - the lab filesystem, attached read-only by plan itself (coldAttach):
//     with no loop device holding the image and nothing mounted, the mount
//     point the empty root 0700 directory on the data XFS, plan runs
//     losetup --find --show --read-only on the image and mounts the device
//     at the mount point with coldMountOptions. A read-only block device
//     cannot replay the XFS log, and the lab XFS was mounted when the host
//     reset, so its log has no unmount record: XFS refuses that mount
//     without norecovery ("recovery required on read-only device"), and with
//     norecovery the mount writes nothing whether the log is clean or not
//     (TestColdAttachOnTheKernel: the dirty log's recovery mount refuses, and
//     the image's bytes are unchanged after the attach, the reads and the
//     detach). That view lacks what only the unreplayed log holds, so plan
//     first reads the log (xfs_logprint -t, read-only) and refuses unless
//     every item beyond its tail is a superblock buffer (labLogCovered): an
//     idle XFS covers its log, and lab02's lab XFS had been idle for hours
//     when the host reset. No quota option is given: r4 reads no quota report on this
//     mount, and the kernel mounts the read-only device without one. Every
//     refusal after the attach unmounts and detaches it again
//     (coldRelease), so a failed plan leaves no loop device or mount; a plan
//     that succeeds binds the device, the mount ID and the options
//     (ColdManifest), and apply re-checks them before every step until its
//     own unmount (09b) and detach (09c);
//   - the contents, read-only: the same inventory, shape, intent and special
//     file checks as w3pp-e4, with the intent's exact size (2451 bytes) and
//     the snapshot state's exact size (14,749 bytes) of M-C r2's
//     observe-suspend lines; the archive set exactly as w3pp-e4's (every file
//     but the verified-in-place guest images and the specials);
//   - forwarding: the #802 held-network exemption does not apply (no live
//     VMM). The same-boot check cannot hold on a boot where the network unit
//     never ran (no service-network/<this boot>), and network-recover refuses
//     for the same reason (networkTransaction's recover path), so plan, 00
//     and 03 run serviceinstall.VerifyIPv4ForwardingNotPreparedAfterReboot
//     instead: no journal for this boot, exactly the installation boot's one
//     completed preparation, and the live settings and interface names equal
//     to the recorded pre-preparation state (what network-recover would
//     restore). Its snapshot is bound at plan and compared at every later
//     guarded step;
//   - the drain: the workspace without the abandoned owner and its route, as
//     for w3pp-e4, with the dead session's pool claim still recorded active
//     in the records (the helper that would release it never ran); its kernel
//     objects are gone with the old boot, which the network absence, the
//     forwarding snapshot's interface set and the runtime half of the drain
//     prove.
//
// What apply does differently from w3pp-e4: no 02q (the mount is read-only:
// nothing on the lab filesystem is renamed, so the owner is archived at its
// workspace path), and 03 runs the post-reboot forwarding check and the
// runtime drain without the owner and with the dead claim instead of
// network-recover. Every archive still precedes every removal: 07 dumps the
// database, 09 makes the anchors, 09a copies the read-only lab filesystem,
// then 08 drops the database (M5-H8) and 09b-09e unmount, detach and remove
// the image.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// ColdForm binds an abandon shape after a host reboot. It pins no boot: the
// teardown runs on the coordinator-accepted boot (AcceptBoot).
type ColdForm struct {
	// RuntimeUID and RuntimeGID own the dead jail's snapshot outputs.
	RuntimeUID uint32
	RuntimeGID uint32
	// HeldClaim is the dead session's pool allocation, still recorded
	// active in the workspace's pool records.
	HeldClaim string
	// SuspendIntentBytes and SnapshotStateBytes are the exact sizes M-C r2's
	// observe-suspend printed (size=2451, state_bytes=14749).
	SuspendIntentBytes int64
	SnapshotStateBytes int64
	// AcceptLoss is the accept-loss route (m5_cold_loss.go): the user's
	// reviewed decision of 30 November accepts losing the lab image's
	// contents, so r4 removes the image without attaching, mounting,
	// log-checking or archiving it. Its decision digest is an input
	// (AcceptLoss). Without it plan attaches the image read-only
	// (coldAttach), the route MC-R r2 refused.
	AcceptLoss bool
}

// coldMountOptions are the options plan mounts the lab filesystem with.
const coldMountOptions = "ro,norecovery,nodev,nosuid,noexec"

// RevokedExitCold is M5Manifest.RevokedExit for a revoked node unit that was
// never started on the teardown's boot (the cold shape; revoked.json read).
const RevokedExitCold = "never-started-after-reboot"

// helperCloseCold is the cold shape's helper close: never started.
const helperCloseCold = "never-started-after-reboot"

// coldLoop is the read-only loop device of the cold shape: set by plan after
// its attach and by apply from the manifest; "" otherwise.
var coldLoop string

var coldLoopDevice = regexp.MustCompile(`^/dev/loop[0-9]{1,3}$`)

// coldForm is the selected abandon shape's cold form, or nil.
func coldForm() *ColdForm {
	if a := m5Abandon(); a != nil {
		return a.Cold
	}
	return nil
}

// retiredBoots are lab02's boots that ended (runbook: M-A and M-B on
// d7a1d856…, the W2″ installation and M-C r2 on 462f4777…, the first
// post-reset route on a185ab02…, ended by the lab host's power loss of 28
// November 17:28:26Z; MC-R, the W2‴ installation and M-D on c1613882…,
// ended by a clean shutdown for the lab host reboot of 1 December 14:32:04Z;
// dd46e37c…, on which nothing was installed, ended by a clean shutdown at 3
// December 14:05:52Z; the coordinator's boot acceptances retire both). No
// acceptance names one of them, and teardown-run.sh names none of them: it
// binds only the bound installation's boot (TestRetiredBootsEqualThePayload;
// the payload tests' RETIRED list is this one).
var retiredBoots = []string{
	"d7a1d856-0f6c-4926-9782-064907e41b68",
	"462f4777-1321-45d4-9d3e-eb7388c580bf",
	"a185ab02-cb3d-4dd0-a176-66f6d902332f",
	"c1613882-bc6d-4db9-8b52-352ee9565fe3",
	"dd46e37c-42bb-46a5-be6a-3131fac96448",
}

// canonicalBoot is the kernel's boot_id form: a random (version 4, RFC 4122
// variant) UUID in lowercase 8-4-4-4-12 hex.
var canonicalBoot = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// acceptedBoot and acceptedBootSHA256 are the cold shape's run boot and the
// SHA-256 of the coordinator's written acceptance of it (AcceptBoot); Use
// clears both.
var acceptedBoot, acceptedBootSHA256 string

// TakesAcceptedBoot reports whether plan and apply of the selected
// installation take the coordinator-accepted boot and its acceptance digest:
// exactly when the selected abandon shape has a post-reset (cold) form. It is
// the one rule for both sides: AcceptBoot refuses the pair whenever it is
// false, and lab-m5-teardown requires the pair for plan and apply whenever it
// is true (and only then), so argument parsing and AcceptBoot cannot
// disagree (M-D's r4 dd5c5150… required the pair for every --abandon while
// AcceptBoot refused it for w5ppp-i5).
func TakesAcceptedBoot() bool { return coldForm() != nil }

// AcceptBoot records the coordinator-accepted boot of the selected
// installation's post-reset shape and the SHA-256 of the written acceptance
// (the text file in the window's evidence). It refuses for every shape
// without a cold form (the success path, w3c-f4, w5-i2, w3pp-e4, w5ppp-i5:
// each runs on its pinned boot; TakesAcceptedBoot), a value that is not a
// canonical boot UUID, a retired boot, the installation boot, an acceptance
// digest that is not 64 lowercase hex digits, and a second, different
// acceptance.
func AcceptBoot(boot, acceptanceSHA256 string) error {
	if selected == nil {
		return errors.New("no installation selected")
	}
	if !TakesAcceptedBoot() {
		name := "the success path"
		if a := m5Abandon(); a != nil {
			name = "abandon shape " + a.Name
		}
		return fmt.Errorf("refusing: an accepted boot is an input of the post-reset shape only; %s runs on its pinned boot %s", name, BootID)
	}
	if !canonicalBoot.MatchString(boot) {
		return fmt.Errorf("refusing: the accepted boot %q is not a canonical boot UUID (lowercase 8-4-4-4-12, version 4)", boot)
	}
	for _, r := range retiredBoots {
		if boot == r {
			return fmt.Errorf("refusing: the accepted boot %s is a retired lab02 boot; stop and escalate", boot)
		}
	}
	if boot == BootID {
		return fmt.Errorf("refusing: the accepted boot %s is the installation boot", boot)
	}
	if !hexPin.MatchString(acceptanceSHA256) {
		return errors.New("refusing: the boot acceptance digest must be the SHA-256 (64 lowercase hex digits) of the coordinator's written acceptance")
	}
	if acceptedBoot != "" && (acceptedBoot != boot || acceptedBootSHA256 != acceptanceSHA256) {
		return errors.New("refusing: another boot acceptance is already recorded for this run")
	}
	acceptedBoot, acceptedBootSHA256 = boot, acceptanceSHA256
	return nil
}

// coldBootAccepted refuses the cold shape until AcceptBoot recorded its boot.
func coldBootAccepted() error {
	if coldForm() != nil && (acceptedBoot == "" || acceptedBootSHA256 == "") {
		return errors.New("refusing: the post-reset shape runs only on the coordinator-accepted boot; none was given (--accepted-boot-id with --boot-acceptance-sha256)")
	}
	if coldLoss() && lossDecisionSHA256 == "" {
		return errors.New("refusing: the accept-loss route runs only with the SHA-256 of the user's recorded loss decision; none was given (--loss-decision-sha256)")
	}
	return nil
}

// runBootID is the boot the teardown runs on: the installation's, or the
// cold shape's accepted boot ("" until AcceptBoot).
func runBootID() string {
	if coldForm() != nil {
		return acceptedBoot
	}
	return BootID
}

// runBootLabel is runBootID for the allowlist: a placeholder before the
// cold shape's boot is accepted.
func runBootLabel() string {
	if b := runBootID(); b != "" {
		return b
	}
	return "<the coordinator-accepted boot>"
}

// labLoopDevice is the loop device that holds the lab image: the data-fs
// receipt's, or the cold shape's read-only attach.
func labLoopDevice() string {
	if coldForm() != nil && coldLoop != "" {
		return coldLoop
	}
	return m5().LoopDevice
}

// drainClaim is the one unreleased pool allocation the plan's workspace
// drain may see: the live VMM's, the cold shape's dead claim, or none.
func drainClaim() string {
	if c := coldForm(); c != nil {
		return c.HeldClaim
	}
	return heldClaim()
}

// jailIDs are the runtime IDs that own the abandoned jail's snapshot outputs.
func (a *AbandonSpec) jailIDs() (uint32, uint32, bool) {
	switch {
	case a.LiveVMM != nil:
		return a.LiveVMM.UID, a.LiveVMM.GID, true
	case a.Cold != nil:
		return a.Cold.RuntimeUID, a.Cold.RuntimeGID, true
	}
	return 0, 0, false
}

// ColdManifest is what plan binds for the cold shape.
type ColdManifest struct {
	BootID string `json:"boot_id"`
	// BootAcceptanceSHA256 is the SHA-256 of the coordinator's written
	// acceptance of BootID (MC-R.1); M5-H6(h) names the manifest, so it
	// covers both.
	BootAcceptanceSHA256 string `json:"boot_acceptance_sha256"`
	InstallBootID        string `json:"installation_boot_id"`
	LoopDevice           string `json:"loop_device"`
	MountOptions         string `json:"mount_options"`
	// Mount is the read-only lab mount (also M5Manifest.LabMount);
	// DataMount the data XFS on this boot (also M5Manifest.DataMount).
	Mount     LabMount `json:"lab_mount"`
	DataMount LabMount `json:"data_mount"`
	// MountPoint is the empty root 0700 mount point before the attach.
	MountPoint Record `json:"mount_point_before_attach"`
	// Forwarding is the post-reboot forwarding check's live snapshot.
	Forwarding json.RawMessage `json:"forwarding_not_prepared_this_boot"`
	// Units are the never-started exec records of the node, helper and
	// network units.
	Units map[string]UnitDetail `json:"units_never_started"`
	// HeldClaim is the dead session's pool claim the drain admits.
	HeldClaim string `json:"dead_pool_claim_recorded"`
	// Log is the lab XFS log's summary at the attach (labLogCovered).
	Log LabLog `json:"xfs_log"`
	// Loss is the accept-loss route's binding (nil on the attach route):
	// the image that is not archived, its stat identity, the statement and
	// the decision digest. LoopDevice, MountOptions, Mount and Log are then
	// empty: nothing is attached or mounted.
	Loss *LossManifest `json:"accept_loss,omitempty"`
	// RunSSHD is what plan's sshd check found of /run/sshd
	// (m5_cold_sshd.go): "present" (the root:root 0755 directory) or
	// "recreated" (absent with ssh.service inactive/dead: plan made it).
	RunSSHD string `json:"run_sshd"`
}

var labLogBlock = regexp.MustCompile(`^[0-9]{1,12}$`)

// labLogCovered is a log whose replay would change nothing but the
// superblock: every item between its tail and its head is a superblock
// buffer (log covering's and a freeze's records; TestColdAttachOnTheKernel
// observed exactly that after a freeze, and inode, AGF, AGI and data buffers
// after unwritten-back changes). The norecovery view is then the
// filesystem's in every path, owner, mode and byte. CLEAN (an unmount record)
// or DIRTY (none: the reset).
func labLogCovered(l LabLog) bool {
	return labLogBlock.MatchString(l.Tail) && labLogBlock.MatchString(l.Head) && (l.State == "CLEAN" || l.State == "DIRTY") &&
		l.OtherItems == 0 && l.FirstOther == "" && l.SuperblockItems >= 0 && l.Transactions >= 0 && (l.Transactions == 0) == (l.SuperblockItems == 0)
}

// neverStarted is a unit with no exec record on this boot.
func neverStarted(d UnitDetail) bool {
	return d == UnitDetail{Result: "success"}
}

var coldUnits = []string{NodeUnit, HelperUnit, NetworkUnit}

// coldUnitsNow reads the three units and requires each inactive/dead with no
// process and no exec record on this boot (or, after 11, not found).
func (e *Env) coldUnitsNow(ctx context.Context) (map[string]UnitDetail, error) {
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	out := map[string]UnitDetail{}
	for _, unit := range coldUnits {
		u, err := e.Host.Unit(ctx, unit)
		if err != nil {
			return nil, err
		}
		d, err := h.UnitDetail(ctx, unit)
		if err != nil {
			return nil, err
		}
		if !stopped(u) || (u.SubState != "dead" && u.LoadState != "not-found") || !neverStarted(d) {
			b, _ := json.Marshal(d)
			return nil, fmt.Errorf("refusing: %s is %s/%s pid %d %s, not the never-started form of the post-reset shape (inactive/dead, no exec record on boot %s): it was started since the reset; stop and escalate", unit, u.ActiveState, u.SubState, u.MainPID, b, runBootID())
		}
		out[unit] = d
	}
	return out, nil
}

// coldGuard re-checks the three units before every changing step.
func (e *Env) coldGuard(ctx context.Context, m *Manifest) error {
	if m.M5 == nil || m.M5.Cold == nil {
		return nil
	}
	_, err := e.coldUnitsNow(ctx)
	return err
}

// coldPreAttach runs, before plan attaches anything, the cold checks that
// need no lab filesystem: the three units never started and the open rows.
func (e *Env) coldPreAttach(ctx context.Context) (map[string]UnitDetail, error) {
	units, err := e.coldUnitsNow(ctx)
	if err != nil {
		return nil, err
	}
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	a := m5Abandon()
	cp, err := h.AbandonState(ctx)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(cp, expectedAbandonCP(a)) {
		b, _ := json.Marshal(cp)
		return nil, fmt.Errorf("refusing: the open control-plane rows differ from the abandoned shape %s (nothing attached): %s", a.Name, b)
	}
	return units, nil
}

func hasAll(list []string, want ...string) bool {
	have := map[string]bool{}
	for _, v := range list {
		have[v] = true
	}
	for _, v := range want {
		if !have[v] {
			return false
		}
	}
	return true
}

// coldMountOK is the rule for the read-only lab mount of dev.
func coldMountOK(mnt LabMount, dev string) bool {
	return mnt.FSType == "xfs" && mnt.Source == dev && mnt.MountID != "" && hasAll(mnt.Options, "ro", "nodev", "nosuid", "noexec") &&
		!hasAll(mnt.Options, "rw") && hasAll(mnt.SuperOptions, "ro", "norecovery") && !hasAll(mnt.SuperOptions, "rw")
}

// coldDataMountOK is the data XFS on this boot: one rw XFS mount of the
// shared source (its mount ID and device are this boot's).
func coldDataMountOK(st LabFSState) bool {
	return st.DataMounts == 1 && st.DataMount.FSType == "xfs" && st.DataMount.Source == m5().SharedSource && hasAll(st.DataMount.Options, "rw") && st.DataMount.MountID != "" && st.DataMount.Device != ""
}

// coldAttach attaches the lab image read-only and mounts it at the lab mount
// point (plan only). Every refusal after losetup releases what it attached.
func (e *Env) coldAttach(ctx context.Context) (*ColdManifest, error) {
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	coldLoop = ""
	st, err := h.LabFS(ctx)
	if err != nil {
		return nil, err
	}
	if len(st.Mounts) != 0 || len(st.Nested) != 0 || len(st.LoopsForImage) != 0 || len(st.Persistent) != 0 {
		b, _ := json.Marshal(st)
		return nil, fmt.Errorf("refusing: the post-reset shape attaches the lab image itself; it must find no loop device holding it and nothing mounted at %s (nothing attached): %s", labMount(), b)
	}
	if !coldDataMountOK(st) {
		b, _ := json.Marshal(st.DataMount)
		return nil, fmt.Errorf("refusing: the data XFS is not one rw XFS mount of %s: %s", m5().SharedSource, b)
	}
	_, dir, err := e.m5ImageRecords()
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
		return nil, fmt.Errorf("refusing: the lab mount point %s is not the empty root 0700 directory on the data XFS (nothing attached; %d entries)", labMount(), len(names))
	}
	dev, err := h.AttachLabReadOnly(ctx)
	if err != nil {
		return nil, e.coldRelease(ctx, fmt.Errorf("read-only attach of the lab image refused: %w", err))
	}
	if !coldLoopDevice.MatchString(dev) {
		return nil, e.coldRelease(ctx, fmt.Errorf("refusing: losetup returned %q, not a loop device", dev))
	}
	coldLoop = dev
	if st, err = h.LabFS(ctx); err != nil {
		return nil, e.coldRelease(ctx, err)
	}
	if st.LoopBacking != m5().Image || st.LoopReadOnly != "1" || !reflect.DeepEqual(st.LoopsForImage, []string{dev}) || len(st.Mounts) != 0 {
		b, _ := json.Marshal(st)
		return nil, e.coldRelease(ctx, fmt.Errorf("refusing: %s is not exactly one read-only loop device backed by the lab image: %s", dev, b))
	}
	// A norecovery view lacks what only the unreplayed log holds: the log
	// beyond its tail must hold superblock records only (an idle XFS covers
	// its log; the reset then only left it without an unmount record).
	lg, err := h.LabLog(ctx, dev)
	if err != nil {
		return nil, e.coldRelease(ctx, fmt.Errorf("reading the lab XFS log summary refused: %w", err))
	}
	if !labLogCovered(lg) {
		b, _ := json.Marshal(lg)
		return nil, e.coldRelease(ctx, fmt.Errorf("refusing: the lab XFS log holds unreplayed changes beyond the superblock (%s): a read-only norecovery view would miss them; stop and escalate", b))
	}
	if err = h.MountLabReadOnly(ctx, dev); err != nil {
		return nil, e.coldRelease(ctx, fmt.Errorf("read-only mount of the lab filesystem refused: %w", err))
	}
	if st, err = h.LabFS(ctx); err != nil {
		return nil, e.coldRelease(ctx, err)
	}
	if len(st.Mounts) != 1 || len(st.Nested) != 0 || !coldMountOK(st.Mounts[0], dev) {
		b, _ := json.Marshal(st.Mounts)
		return nil, e.coldRelease(ctx, fmt.Errorf("refusing: the lab mount is not one read-only %s XFS mount of %s: %s", coldMountOptions, dev, b))
	}
	return &ColdManifest{BootID: runBootID(), BootAcceptanceSHA256: acceptedBootSHA256, InstallBootID: BootID, LoopDevice: dev, MountOptions: coldMountOptions, Mount: st.Mounts[0], DataMount: st.DataMount,
		MountPoint: mp, HeldClaim: coldForm().HeldClaim, Log: lg}, nil
}

// coldRelease undoes plan's read-only attach after a refusal: it unmounts
// the lab mount point if a loop device of the image is mounted there, then
// detaches every loop device backed by the image (plan found none before its
// attach), and requires both gone. It returns cause, or cause with the
// release's own failure.
func (e *Env) coldRelease(ctx context.Context, cause error) error {
	defer func() { coldLoop = "" }()
	h, err := e.m5Host()
	if err != nil {
		return fmt.Errorf("%w; and releasing the read-only lab attach failed: %v", cause, err)
	}
	var problems []string
	st, err := h.LabFS(ctx)
	if err != nil {
		return fmt.Errorf("%w; and releasing the read-only lab attach failed: %v", cause, err)
	}
	loops := map[string]bool{}
	for _, d := range st.LoopsForImage {
		loops[d] = true
	}
	if coldLoop != "" {
		loops[coldLoop] = true
	}
	for _, mnt := range st.Mounts {
		if loops[mnt.Source] {
			if err = h.UnmountLab(ctx); err != nil {
				problems = append(problems, "umount: "+err.Error())
			}
			break
		}
	}
	devs := make([]string, 0, len(loops))
	for d := range loops {
		devs = append(devs, d)
	}
	sort.Strings(devs)
	for _, d := range devs {
		coldLoop = d
		if st, err = h.LabFS(ctx); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if st.LoopBacking == m5().Image {
			if err = h.DetachLoop(ctx); err != nil {
				problems = append(problems, "losetup -d "+d+": "+err.Error())
			}
		}
	}
	// The kernel may finish a detach after losetup -d returns
	// (loopReleaseWait, m5_apply.go): poll for the release, then judge
	// strictly. MC-R r2 judged at once and reported a release that a disk
	// survey 20 s later showed complete.
	if st, _, err = awaitLoopRelease(ctx, h, func(st LabFSState) bool { return len(st.LoopsForImage) == 0 }); err != nil {
		problems = append(problems, err.Error())
	} else {
		for _, mnt := range st.Mounts {
			if loops[mnt.Source] {
				problems = append(problems, "the lab filesystem is still mounted at "+labMount())
			}
		}
		if len(st.LoopsForImage) != 0 {
			problems = append(problems, fmt.Sprintf("loop devices still hold the image: %v", st.LoopsForImage))
		}
	}
	if len(problems) != 0 {
		return fmt.Errorf("%w; and releasing the read-only lab attach failed (%s): coordinator review before anything else", cause, strings.Join(problems, "; "))
	}
	return cause
}

// m5CheckColdStack is m5CheckLabStack for the cold shape: exactly the
// planned read-only attach, the data XFS as planned (plan, every guard
// before the unmount).
func m5CheckColdStack(st LabFSState, c *ColdManifest) error {
	if c == nil {
		return errors.New("the post-reset shape's read-only attach is not bound")
	}
	if c.Loss != nil {
		return m5CheckLossStack(st, c)
	}
	if len(st.Mounts) != 1 || len(st.Nested) != 0 || !reflect.DeepEqual(st.Mounts[0], c.Mount) || !coldMountOK(st.Mounts[0], c.LoopDevice) {
		b, _ := json.Marshal(st.Mounts)
		return fmt.Errorf("the lab mount is not the planned read-only mount %s of %s: %s", c.Mount.MountID, c.LoopDevice, b)
	}
	if st.LoopBacking != m5().Image || st.LoopReadOnly != "1" || !reflect.DeepEqual(st.LoopsForImage, []string{c.LoopDevice}) {
		return fmt.Errorf("the loop device is not exactly the planned read-only %s backed by the image", c.LoopDevice)
	}
	if !coldDataMountOK(st) || !reflect.DeepEqual(st.DataMount, c.DataMount) {
		return errors.New("the data XFS is not one rw mount of the shared source at its planned mount ID and device")
	}
	if len(st.Persistent) != 0 {
		return fmt.Errorf("a persistent mount record names the lab filesystem: %v", st.Persistent)
	}
	return nil
}

// labMountID is the lab mount's ID this run unmounts.
func labMountID(m *Manifest) string {
	if m.M5.Cold != nil {
		return m.M5.Cold.Mount.MountID
	}
	// (The accept-loss route mounts nothing and runs no 09b.)
	return m.M5.DataFS.MountID
}

// coldForwarding runs the post-reboot forwarding check and requires its
// snapshot to be of the teardown's boot.
func (e *Env) coldForwarding(ctx context.Context) (json.RawMessage, error) {
	h, err := e.m5Host()
	if err != nil {
		return nil, err
	}
	b, err := h.ForwardingNotPreparedAfterReboot(ctx)
	if err != nil {
		return nil, fmt.Errorf("owned forwarding not proven absent on boot %s (post-reboot check; no held-network exemption): %w", runBootID(), err)
	}
	var s struct {
		BootID string `json:"boot_id"`
	}
	if json.Unmarshal(b, &s) != nil || s.BootID != runBootID() {
		return nil, fmt.Errorf("refusing: the forwarding snapshot is not of boot %s", runBootID())
	}
	return b, nil
}

// recheckColdForwarding is 00's re-run of plan's post-reboot forwarding check.
func (e *Env) recheckColdForwarding(ctx context.Context, m *Manifest) error {
	if m.M5 == nil || m.M5.Cold == nil {
		return nil
	}
	b, err := e.coldForwarding(ctx)
	if err != nil {
		return err
	}
	if !sameJSON(b, m.M5.Cold.Forwarding) {
		return errors.New("refusing: the forwarding state changed since plan")
	}
	return nil
}

// stepForwardingCold is 03 for the cold shape: nothing to roll back (no
// preparation on this boot), so it re-runs the post-reboot forwarding check
// against the plan, the runtime drain without the abandoned owner and with
// the dead claim, and the network absence, and records the unchanged journal.
func (e *Env) stepForwardingCold(ctx context.Context, m *Manifest, sha string) (forwardingResult, error) {
	var res forwardingResult
	if ok, detail, err := e.readStep(stepForwarding, "done", sha); err != nil || ok {
		if err == nil {
			err = json.Unmarshal(detail, &res)
		}
		return res, err
	}
	if err := e.requireDone(sha, stepNodeStop, stepHelperStop); err != nil {
		return res, err
	}
	if err := e.guardStep(ctx, m, sha, nil); err != nil {
		return res, err
	}
	for _, u := range []string{NodeUnit, HelperUnit} {
		if _, err := e.unitIs(ctx, u, func(s UnitState) bool { return loadedFrom(u)(s) && stopped(s) }); err != nil {
			return res, err
		}
	}
	now, err := e.coldForwarding(ctx)
	if err != nil {
		return res, err
	}
	if !sameJSON(now, m.M5.Cold.Forwarding) {
		return res, errors.New("refusing: the forwarding state changed since plan")
	}
	h, err := e.m5Host()
	if err != nil {
		return res, err
	}
	a := m5Abandon()
	if m.M5.Cold.Loss != nil {
		// The accept-loss route: the workspace and the forwarding journal are
		// in the unread image; the runtime half of the drain and the network
		// absence, and no journal to compare.
		if err = h.RuntimeResidueAbsent(ctx); err != nil {
			return res, fmt.Errorf("runtime residue verifier (the accept-loss route) refused: %w", err)
		}
		if err = e.checkNetworkAbsence(ctx); err != nil {
			return res, err
		}
		res.Snapshot = now
		return res, e.writeStep(stepForwarding, "done", sha, res, false)
	}
	if err = h.RuntimeDrainedExcept(ctx, abandonSkip(a), m.M5.Cold.HeldClaim); err != nil {
		return res, fmt.Errorf("runtime drain verifier (without the abandoned %v, the dead claim %s recorded) refused: %w", abandonSkip(a), m.M5.Cold.HeldClaim, err)
	}
	if err = e.checkNetworkAbsence(ctx); err != nil {
		return res, err
	}
	if res.Journal, err = e.inventory(NetworkJournal, e.rootOnly(), false); err != nil {
		return res, err
	}
	if !reflect.DeepEqual(res.Journal, planNetworkJournal(m)) {
		return res, errors.New("network journal changed since plan")
	}
	res.Snapshot = now
	return res, e.writeStep(stepForwarding, "done", sha, res, false)
}

// coldConsistent re-checks at apply what plan bound for the cold shape.
func coldConsistent(x *M5Manifest) bool {
	c, b := coldForm(), x.Cold
	if (c == nil) != (b == nil) {
		return false
	}
	if c == nil {
		return true
	}
	if c.AcceptLoss != (b.Loss != nil) {
		return false
	}
	if b.Loss != nil {
		return lossConsistent(x)
	}
	if acceptedBoot == "" || b.BootID != acceptedBoot || !hexPin.MatchString(b.BootAcceptanceSHA256) || b.BootAcceptanceSHA256 != acceptedBootSHA256 || b.InstallBootID != BootID || !coldLoopDevice.MatchString(b.LoopDevice) || b.MountOptions != coldMountOptions || !coldMountOK(b.Mount, b.LoopDevice) ||
		!reflect.DeepEqual(x.LabMount, b.Mount) || !reflect.DeepEqual(x.DataMount, b.DataMount) || b.DataMount.Source != m5().SharedSource || b.HeldClaim != c.HeldClaim ||
		b.MountPoint.Kind != "dir" || b.MountPoint.Mode != 0o700 || b.MountPoint.Device != x.ImageDir.Device || x.LiveVMM != nil || len(b.Units) != len(coldUnits) || !labLogCovered(b.Log) || !runSSHDBound(b.RunSSHD) {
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

// coldSpecials is specialsThisBoot for the cold shape: the jailer made the
// misc device on the installation boot, so its minor is the dynamic one of
// that boot, which this boot's /proc/misc cannot vouch for; it is admitted
// as the product's reboot inventory admits it (major 10, any minor up to
// 1048575; hostruntime reboot_nonregular.go specialObjectValid), and the
// manifest binds the exact node (accepted_special_files).
func coldSpecials(sp []SpecialFile, a *AbandonSpec) error {
	for _, s := range sp {
		_, name, _ := abandonSpecialName(s.Path, a)
		if r := jailSpecials[name]; r.misc != "" && (s.Major != 10 || s.Minor > 1<<20-1) {
			return fmt.Errorf("refusing: the abandoned jail's %s is device %d:%d, not a misc device", s.Path, s.Major, s.Minor)
		}
	}
	return nil
}

// coldDescription is the allowlist line of the cold form ("" without one).
func coldDescription() string {
	c := coldForm()
	if c == nil {
		return ""
	}
	if c.AcceptLoss {
		return lossDescription()
	}
	accepted := "the boot the coordinator accepted in writing (--accepted-boot-id with --boot-acceptance-sha256, the SHA-256 of the written acceptance; none given yet)"
	if acceptedBoot != "" {
		accepted = fmt.Sprintf("the coordinator-accepted boot %s (written acceptance sha256 %s)", acceptedBoot, acceptedBootSHA256)
	}
	return fmt.Sprintf("binding: ABANDON %s post-reset form: runs on %s only, both bound in the manifest's m5.cold and given again to apply; never on a retired boot %v (the installation's records keep boot %s); the node, helper and network units inactive/dead and never started on this boot (no exec record), re-checked before every changing step; no live VMM (process guard, network absence and the idle jail probe from plan on); plan attaches %s read-only (losetup --find --show --read-only) and mounts it at %s with %s, after finding no loop device and nothing mounted and the mount point the empty root 0700 directory on the data XFS; every plan refusal unmounts and detaches it; the device, mount ID and options are bound and re-checked until 09b/09c; the open rows read before the attach; forwarding: no preparation on this boot (no service-network/%s), exactly boot %s's completed preparation, the live IPv4 settings and interface names equal to its recorded pre-preparation state (no held-network exemption, no network-recover at 03); the drain without %v with the dead claim %s recorded; no 02q (nothing on the lab filesystem is changed), the owner archived at its workspace path; the intent exactly %d bytes, the snapshot state exactly %d bytes",
		m5Abandon().Name, accepted, retiredBoots, BootID, m5().Image, labMount(), coldMountOptions, runBootLabel(), BootID, abandonSkip(m5Abandon()), c.HeldClaim, c.SuspendIntentBytes, c.SnapshotStateBytes)
}
