package m3teardown

// What the abandoned owner's stopped VMM left on the lab filesystem (the
// first M-A attempt refused at plan on the jail's api.socket, PR #548).
//
// The source run a65ea46d… was launched (E.1), ran, and was suspended (E.4):
// its VMM exited, and nothing ever resumed or cleaned it. On the success path
// checkpoint cleanup removes that jail; here it stays, with what the jailer
// and Firecracker made in it (internal/hostruntime persistent_linux.go,
// checkpoint_backend_linux.go; the same set persistent_delete_linux.go's
// deleteAllowed and reboot_nonregular.go's specialObjectValid enumerate, and
// docs/reboot-nonregular-context.md observed on lab: devices 0600, sockets
// 0700, the jail's runtime UID/GID):
//
//	persistent-disks/<owner>/{firecracker,jailer}            regular, root 0555
//	persistent-disks/<owner>/jails/firecracker/<owner>/root/  runtime 0700
//	  dev/ dev/net/ run/                                      runtime 0700 dirs
//	  vmlinux initrd root.ext4 data.ext4 firecracker          regular
//	  firecracker.pid                                         regular (root:helper)
//	  api.socket vsock.sock vsock.sock_52                     Unix sockets
//	  dev/kvm 10:232, dev/net/tun 10:200, dev/urandom 1:9,
//	  dev/userfaultfd 10:<this boot's misc minor>             character devices
//
// The jailer reads userfaultfd's minor from /proc/misc when it makes the node
// (a dynamic misc minor: 257 in the lab's reboot diagnostic). The run was
// launched on the installation boot, which r4 requires (BootID), so the node
// must carry exactly the minor this boot's /proc/misc lists for userfaultfd;
// another 10:x would be another misc device under that name.
//
// No FIFO or block device is ever made there (no logger or metrics FIFO is
// configured), and the jailer's bind mount of the jail onto itself lives in
// its own mount namespace, gone with it: a mount inside the jail still
// refuses (nested filesystem, the lab stack's mountinfo check). The suspend
// unlinked the snapshot outputs from the jail after copying them into
// checkpoint-captures/<checkpoint>.
//
// Admitted: exactly those seven names below exactly that one jail of the
// abandoned owner (under the workspace before 02q, the quarantine after it),
// each of the kind, mode and device number above, single-link, empty, owned
// by the jail root's runtime UID/GID, on the jail's filesystem; and only when
// no process uses them (specialsIdle). Every other special file, anywhere,
// refuses as before. The admitted list is bound in the manifest
// (accepted_special_files) and must be identical at every later lab
// inventory (moved with the owner by 02q). 09a records each in the archive
// record (special_files_not_copied) and copies its directory without it: a
// socket or a device node has no content to archive.
//
// The owner also holds the suspended run's guest images, far beyond the lab
// archive bound (1 GiB): the checkpoint store and the capture each hold
// root.ext4 (2 GiB), data.ext4 (1 GiB) and memory.bin (512 MiB), and the
// jail keeps the run's own root.ext4 and data.ext4. They are verified in
// place, like the pinned candidate images, and not copied: the store's and
// the capture's against the checkpoint manifest's artifact digests (bound
// below; the manifest itself is bound by ManifestSHA256), the jail's against
// the plan inventory's digest. The archive keeps every record, journal,
// manifest, state.bin, kernel and binary byte for byte.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// AbandonArtifact is one checkpoint artifact as the manifest binds it.
type AbandonArtifact struct {
	Bytes  int64
	SHA256 string
}

type jailSpecial struct {
	kind         string
	mode         uint32
	major, minor uint32
	// misc names the /proc/misc entry whose minor this boot's kernel
	// assigned (bootMiscMinor); minor is then unused.
	misc string
}

// jailSpecials are the jail-root-relative special files a launched, then
// stopped, Firecracker jail holds.
var jailSpecials = map[string]jailSpecial{
	"api.socket":      {kind: kindSocket, mode: 0o700},
	"vsock.sock":      {kind: kindSocket, mode: 0o700},
	"vsock.sock_52":   {kind: kindSocket, mode: 0o700},
	"dev/kvm":         {kind: kindCharDevice, mode: 0o600, major: 10, minor: 232},
	"dev/net/tun":     {kind: kindCharDevice, mode: 0o600, major: 10, minor: 200},
	"dev/urandom":     {kind: kindCharDevice, mode: 0o600, major: 1, minor: 9},
	"dev/userfaultfd": {kind: kindCharDevice, mode: 0o600, major: 10, misc: "userfaultfd"},
}

// abandonFleets are the two places the abandoned owner lives on the lab
// filesystem: the workspace fleet before 02q, the quarantine's after it.
func abandonFleets(a *AbandonSpec) []string {
	return []string{workspaceRel + "/fleet", a.Quarantine + "/fleet"}
}

// abandonJail is the abandoned owner's own run's jail root under fleet.
func abandonJail(fleet string, a *AbandonSpec) string {
	return fleet + "/" + a.Owner + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root"
}

// abandonSpecialName returns the jail fleet and the jail-relative name of an
// admitted path, or ok false.
func abandonSpecialName(rel string, a *AbandonSpec) (fleet, name string, ok bool) {
	for _, f := range abandonFleets(a) {
		j := abandonJail(f, a) + "/"
		if n := strings.TrimPrefix(rel, j); n != rel {
			if _, known := jailSpecials[n]; known {
				return f, n, true
			}
		}
	}
	return "", "", false
}

func abandonAdmit(a *AbandonSpec) func(string) bool {
	return func(rel string) bool { _, _, ok := abandonSpecialName(rel, a); return ok }
}

// specialRuleOK is the per-file rule, without the jail root's identity and
// without a misc device's boot-assigned minor (specialsThisBoot).
func specialRuleOK(s SpecialFile, a *AbandonSpec) error {
	_, name, ok := abandonSpecialName(s.Path, a)
	if !ok {
		return fmt.Errorf("refusing special file outside the abandoned jail: %s", s.Path)
	}
	r := jailSpecials[name]
	if s.Kind != r.kind || s.Mode != r.mode || s.Links != 1 || s.Size != 0 || !runtimeID(s.UID) || !runtimeID(s.GID) || s.Major != r.major || (r.misc == "" && s.Minor != r.minor) {
		return fmt.Errorf("refusing: the abandoned jail's special file differs from a stopped Firecracker jail's: %s (%s %d:%d %o links %d size %d device %d:%d)", s.Path, s.Kind, s.UID, s.GID, s.Mode, s.Links, s.Size, s.Major, s.Minor)
	}
	return nil
}

// checkAbandonSpecials validates admitted files against the inventory: each
// passes specialRuleOK, all lie in one jail, whose root directory is in the
// inventory and owns them, on its device.
func checkAbandonSpecials(inv Inventory, sp []SpecialFile, a *AbandonSpec) error {
	jail := ""
	for _, s := range sp {
		if err := specialRuleOK(s, a); err != nil {
			return err
		}
		f, _, _ := abandonSpecialName(s.Path, a)
		j := abandonJail(f, a)
		if jail != "" && j != jail {
			return errors.New("refusing: special files in two abandoned jails")
		}
		jail = j
		root, ok := inv[j]
		if !ok || root.Kind != "dir" || root.UID != s.UID || root.GID != s.GID || root.Device != s.Device {
			return fmt.Errorf("refusing: the special file %s is not the jail root's (owner, device)", s.Path)
		}
	}
	return nil
}

// procMisc is the kernel's misc device table; tests replace it.
var procMisc = "/proc/misc"

// bootMiscMinor is the minor this boot's kernel assigned the misc device
// name: exactly one /proc/misc line "<minor> <name>".
func bootMiscMinor(name string) (uint32, error) {
	f, err := os.Open(procMisc)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return 0, err
	}
	found, minor := 0, uint32(0)
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != name {
			continue
		}
		var n uint32
		if _, err := fmt.Sscan(fields[0], &n); err != nil || fmt.Sprint(n) != fields[0] || n > 1<<20-1 {
			return 0, fmt.Errorf("unreadable %s line for %s", procMisc, name)
		}
		found, minor = found+1, n
	}
	if found != 1 {
		return 0, fmt.Errorf("%s lists %d %s devices", procMisc, found, name)
	}
	return minor, nil
}

// specialsThisBoot requires each admitted misc device to carry the minor
// this boot's kernel assigned it: the jailer made it on this boot from that
// same table.
func specialsThisBoot(sp []SpecialFile, a *AbandonSpec) error {
	for _, s := range sp {
		_, name, _ := abandonSpecialName(s.Path, a)
		r := jailSpecials[name]
		if r.misc == "" {
			continue
		}
		minor, err := bootMiscMinor(r.misc)
		if err != nil {
			return fmt.Errorf("refusing %s: %w", s.Path, err)
		}
		if s.Minor != minor {
			return fmt.Errorf("refusing: the abandoned jail's %s is device %d:%d, not this boot's %s (10:%d)", s.Path, s.Major, s.Minor, r.misc, minor)
		}
	}
	return nil
}

// specialProbe is one admitted file at its host path.
type specialProbe struct {
	path, kind string
	dev, ino   uint64
}

// probeAbandonSpecials runs specialsIdle for the admitted files, or, with a
// holder (the live VMM's PID at plan), specialsHeldOnlyBy.
func (e *Env) probeAbandonSpecials(inv Inventory, sp []SpecialFile, a *AbandonSpec, holder int) error {
	if len(sp) == 0 {
		return nil
	}
	f, _, _ := abandonSpecialName(sp[0].Path, a)
	jail := abandonJail(f, a)
	dirs := map[[2]uint64]bool{}
	for k, r := range inv {
		if r.Kind == "dir" && (k == jail || under(k, jail)) {
			dirs[[2]uint64{r.Device, r.Inode}] = true
		}
	}
	var probes []specialProbe
	for _, s := range sp {
		probes = append(probes, specialProbe{path: e.path(labMount() + "/" + s.Path), kind: s.Kind, dev: s.Device, ino: s.Inode})
	}
	if holder > 0 {
		return specialsHeldOnlyBy(e.path(labMount()+"/"+jail), dirs, probes, holder)
	}
	return specialsIdle(e.path(labMount()+"/"+jail), dirs, probes)
}

func sortSpecials(sp []SpecialFile) {
	sort.Slice(sp, func(i, j int) bool { return sp[i].Path < sp[j].Path })
}

// movedSpecials maps the plan's list (workspace paths) to fleet.
func movedSpecials(plan []SpecialFile, fleet string) []SpecialFile {
	out := make([]SpecialFile, 0, len(plan))
	for _, s := range plan {
		s.Path = fleet + strings.TrimPrefix(s.Path, workspaceRel+"/fleet")
		out = append(out, s)
	}
	sortSpecials(out)
	return out
}

// labInventory is the lab filesystem inventory. On the success path it is
// exactly inventory. In the abandon mode it admits the abandoned jail's
// special files, validates them and probes them idle; plan is nil at plan
// (the list is returned for binding), otherwise the list must equal the
// plan's, at the workspace before 02q or the quarantine after it.
func (e *Env) labInventory(plan *AbandonManifest) (Inventory, []SpecialFile, error) {
	a := m5Abandon()
	if a == nil {
		inv, err := e.inventory(labMount(), e.labPolicy(), false)
		return inv, nil, err
	}
	inv, sp, err := e.inventoryWith(labMount(), e.labPolicy(), false, abandonAdmit(a))
	if err != nil {
		return nil, nil, err
	}
	sortSpecials(sp)
	if err = checkAbandonSpecials(inv, sp, a); err != nil {
		return nil, nil, err
	}
	if a.Cold != nil {
		// Made on the installation boot, before the reset (m5_cold.go).
		err = coldSpecials(sp, a)
	} else {
		err = specialsThisBoot(sp, a)
	}
	if err != nil {
		return nil, nil, err
	}
	// At plan, and at apply while the guard just saw the planned process
	// alive (00's recheck, before r4's helper stop), the w3pp-e4 VMM still
	// runs: its jail's specials may be held by it alone, and the sockets are
	// not connect-probed (m5_abandon_live.go). Every inventory after the
	// helper stop requires them idle.
	holder := 0
	if f := liveVMMForm(); f != nil && (plan == nil || e.liveHolder == f.PID) {
		holder = f.PID
	}
	if plan != nil {
		fleet := workspaceRel + "/fleet"
		if len(sp) > 0 {
			fleet, _, _ = abandonSpecialName(sp[0].Path, a)
		} else if _, ok := inv[abandonJail(a.Quarantine+"/fleet", a)]; ok {
			fleet = a.Quarantine + "/fleet"
		}
		if want := movedSpecials(plan.Specials, fleet); !(len(want) == 0 && len(sp) == 0) && !reflect.DeepEqual(sp, want) {
			return nil, nil, errors.New("refusing: the abandoned jail's special files differ from the plan")
		}
	}
	if err = e.probeAbandonSpecials(inv, sp, a, holder); err != nil {
		return nil, nil, err
	}
	return inv, sp, nil
}

// abandonInPlace returns the abandoned owner's guest images in inv (lab
// paths, at either fleet) with the digest each must keep: a checkpoint
// artifact (store or capture) exactly the manifest's, the jail's two disks
// the plan inventory's (planInv, workspace paths). Any of those paths present
// with another kind, size or digest refuses.
func abandonInPlace(inv, planInv Inventory, a *AbandonSpec) (map[string]string, error) {
	out := map[string]string{}
	for _, fleet := range abandonFleets(a) {
		owner := fleet + "/" + a.Owner
		for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
			for name, art := range a.Artifacts {
				rel := owner + "/" + dir + "/" + a.Checkpoint + "/" + name
				r, ok := inv[rel]
				if !ok {
					continue
				}
				if r.Kind != "file" || r.Size != art.Bytes || r.SHA256 != art.SHA256 {
					return nil, fmt.Errorf("refusing: the abandoned checkpoint artifact %s differs from the manifest's (%s %d bytes %s)", rel, r.Kind, r.Size, r.SHA256)
				}
				out[rel] = art.SHA256
			}
		}
		if a.SnapshotMemoryBytes > 0 {
			// The suspending shape: Firecracker's memory output in the jail,
			// at the plan's digest and the guest's exact memory size.
			memName, _ := snapshotOutputs(a)
			rel := abandonJail(fleet, a) + "/" + memName
			if r, ok := inv[rel]; ok {
				p, planned := planInv[abandonJail(workspaceRel+"/fleet", a)+"/"+memName]
				if r.Kind != "file" || r.Size != a.SnapshotMemoryBytes || !planned || p.Kind != "file" || p.Size != r.Size || p.SHA256 != r.SHA256 {
					return nil, fmt.Errorf("refusing: the abandoned jail's snapshot memory %s differs from the plan or from the guest's memory size (%s %d bytes)", rel, r.Kind, r.Size)
				}
				out[rel] = r.SHA256
			}
		}
		if a.Launch != nil {
			// The transitioning shape: the transition's payload copies in its
			// jail (copyCheckpointPayloadAndBoot verified each against the
			// manifest before the spawn guard), at the manifest's digests.
			for name, artifact := range targetPayload {
				rel := targetJail(fleet, a) + "/" + name
				r, ok := inv[rel]
				if !ok {
					continue
				}
				art := a.Artifacts[artifact]
				if r.Kind != "file" || art.SHA256 == "" || r.Size != art.Bytes || r.SHA256 != art.SHA256 {
					return nil, fmt.Errorf("refusing: the transition's payload copy %s differs from the manifest's %s (%s %d bytes %s)", rel, artifact, r.Kind, r.Size, r.SHA256)
				}
				out[rel] = art.SHA256
			}
		}
		for _, name := range []string{"root.ext4", "data.ext4"} {
			rel := abandonJail(fleet, a) + "/" + name
			r, ok := inv[rel]
			if !ok {
				continue
			}
			// The run's own disk: the capture cloned it whole, so its size
			// is the manifest's; its bytes are bound by the plan.
			planned := abandonJail(workspaceRel+"/fleet", a) + "/" + name
			p, ok := planInv[planned]
			if r.Kind != "file" || r.Size != a.Artifacts[name].Bytes || !ok || p.Kind != "file" || p.Size != r.Size || p.SHA256 != r.SHA256 {
				return nil, fmt.Errorf("refusing: the abandoned jail's disk %s differs from the plan or from the manifest's disk size (%s %d bytes)", rel, r.Kind, r.Size)
			}
			out[rel] = r.SHA256
		}
	}
	return out, nil
}

// labInPlace is every lab path verified in place and not copied: the pinned
// candidate images and, in the abandon mode, abandonInPlace.
func labInPlace(inv, planInv Inventory) (map[string]string, error) {
	out := labSkipped()
	if a := m5Abandon(); a != nil {
		extra, err := abandonInPlace(inv, planInv, a)
		if err != nil {
			return nil, err
		}
		for k, v := range extra {
			out[k] = v
		}
	}
	return out, nil
}

// archiveFleet is where 09a meets the abandoned owner: the quarantine's
// fleet after 02q, or the workspace's for the post-reset form, which moves
// nothing on its read-only lab filesystem.
func archiveFleet(a *AbandonSpec) string {
	if a.Cold != nil {
		return workspaceRel + "/fleet"
	}
	return a.Quarantine + "/fleet"
}

// inPlaceAsPlanned refuses unless what 09a verifies in place is exactly the
// pinned candidate images and the plan's verified_not_copied, moved to the
// quarantine (archiveFleet): an image of the plan's that vanished since would
// otherwise be neither copied nor verified, and the receipt's list is the
// manifest's.
func inPlaceAsPlanned(skip map[string]string, m *Manifest) error {
	a := m5Abandon()
	if a == nil {
		return nil
	}
	if m.M5.Abandon == nil {
		return errors.New("abandon manifest missing")
	}
	want := labSkipped()
	for k, v := range m.M5.Abandon.InPlace {
		want[archiveFleet(a)+strings.TrimPrefix(k, workspaceRel+"/fleet")] = v
	}
	if !reflect.DeepEqual(skip, want) {
		return errors.New("refusing: the guest images verified in place differ from the plan's verified_not_copied")
	}
	return nil
}

// archivedSpecials are the plan's special files at the quarantine (or, for
// the post-reset form, the workspace), where 09a meets them.
func archivedSpecials(m *Manifest) []SpecialFile {
	a := m5Abandon()
	if a == nil || m.M5.Abandon == nil || len(m.M5.Abandon.Specials) == 0 {
		return nil
	}
	return movedSpecials(m.M5.Abandon.Specials, archiveFleet(a))
}

// specialsConsistent is the apply-time recheck of the bound list.
func specialsConsistent(sp []SpecialFile, a *AbandonSpec) bool {
	jail := abandonJail(workspaceRel+"/fleet", a) + "/"
	for i, s := range sp {
		if !strings.HasPrefix(s.Path, jail) || specialRuleOK(s, a) != nil || (i > 0 && sp[i-1].Path >= s.Path) || filepath.Clean(s.Path) != s.Path {
			return false
		}
	}
	return true
}
