//go:build linux

package m3teardown

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// jailSpecialPaths are the special files writeJail leaves (jail-relative).
var jailSpecialPaths = []string{"api.socket", "dev/kvm", "dev/net/tun", "dev/urandom", "dev/userfaultfd", "vsock.sock"}

// checkAbandonArchive: the plan bound the jail's special files and the
// guest images; 09a copied neither, recorded both, and archived every other
// path of the jail and the owner byte for byte.
func checkAbandonArchive(t *testing.T, af *m5AbandonFixture, m *Manifest, r *Receipt) {
	t.Helper()
	a := af.a
	wsJail := abandonJail(workspaceRel+"/fleet", a)
	qJail := abandonJail(a.Quarantine+"/fleet", a)
	var planned, archived []string
	for _, s := range m.M5.Abandon.Specials {
		planned = append(planned, strings.TrimPrefix(s.Path, wsJail+"/"))
		if s.UID != jailUID || s.GID != jailUID || s.Links != 1 {
			t.Fatalf("bound special %+v", s)
		}
	}
	for _, s := range r.M5.LabArchive.SpecialNotCopied {
		archived = append(archived, strings.TrimPrefix(s.Path, qJail+"/"))
	}
	if strings.Join(planned, ",") != strings.Join(jailSpecialPaths, ",") || strings.Join(archived, ",") != strings.Join(jailSpecialPaths, ",") {
		t.Fatalf("special files bound %v, recorded %v", planned, archived)
	}
	if got := m.M5.Abandon.Specials[1]; got.Kind != kindCharDevice || got.Major != 10 || got.Minor != 232 || got.Mode != 0o600 {
		t.Fatalf("dev/kvm bound as %+v", got)
	}
	inPlace := []string{}
	for k := range m.M5.Abandon.InPlace {
		inPlace = append(inPlace, strings.TrimPrefix(k, workspaceRel+"/fleet/"+a.Owner+"/"))
	}
	sort.Strings(inPlace)
	want := []string{
		"checkpoint-artifacts/" + a.Checkpoint + "/data.ext4", "checkpoint-artifacts/" + a.Checkpoint + "/memory.bin", "checkpoint-artifacts/" + a.Checkpoint + "/root.ext4",
		"checkpoint-captures/" + a.Checkpoint + "/data.ext4", "checkpoint-captures/" + a.Checkpoint + "/memory.bin", "checkpoint-captures/" + a.Checkpoint + "/root.ext4",
		"persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root/data.ext4", "persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root/root.ext4",
	}
	if strings.Join(inPlace, ",") != strings.Join(want, ",") {
		t.Fatalf("verified in place %v", inPlace)
	}
	for _, rel := range want {
		if _, ok := r.M5.LabArchive.VerifiedInPlace[a.Quarantine+"/fleet/"+a.Owner+"/"+rel]; !ok {
			t.Fatalf("archive record lacks verified-in-place %s", rel)
		}
	}
	arch := labArchiveTarget() + "/" + a.Quarantine + "/fleet/" + a.Owner + "/"
	for _, rel := range want {
		if ok, _ := exists(af.env.path(arch + rel)); ok {
			t.Fatalf("guest image %s was copied", rel)
		}
	}
	ja := labArchiveTarget() + "/" + qJail
	for _, n := range jailSpecialPaths {
		if ok, _ := exists(af.env.path(ja + "/" + n)); ok {
			t.Fatalf("special file %s was copied", n)
		}
	}
	for _, n := range []string{"vmlinux", "initrd", "firecracker", "firecracker.pid", "dev/net", "run"} {
		if ok, _ := exists(af.env.path(ja + "/" + n)); !ok {
			t.Fatalf("archive lacks the jail's %s", n)
		}
	}
	for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
		if ok, _ := exists(af.env.path(arch + dir + "/" + a.Checkpoint + "/state.bin")); !ok {
			t.Fatalf("archive lacks %s state.bin", dir)
		}
	}
	st, err := os.Lstat(af.env.path(ja))
	if id, _ := identity(st); err != nil || id.uid != jailUID || st.Mode().Perm() != 0o700 {
		t.Fatal("archived jail root lost its owner or mode", err)
	}
}

// TestM5AbandonSpecialFileMutations: only the seven known special files of
// the abandoned run's own jail are admitted, each exactly as a stopped
// Firecracker jail holds it and idle; everything else refuses at plan.
func TestM5AbandonSpecialFileMutations(t *testing.T) {
	type edit func(af *m5AbandonFixture)
	cases := []struct {
		name string
		edit edit
		want string
	}{
		{"socket outside the abandoned subtree", func(af *m5AbandonFixture) {
			af.dir(af.ws+"/fleet/stray", 0o700)
			af.staleSocket(af.ws + "/fleet/stray/api.socket")
		}, "refusing special file"},
		{"socket in the owner but outside the jail", func(af *m5AbandonFixture) { af.staleSocket(af.owner + "/persistent/api.socket") }, "refusing special file"},
		{"socket of another name in the jail", func(af *m5AbandonFixture) { af.staleSocket(af.jail() + "/metrics.socket") }, "refusing special file"},
		{"socket in the jail's run directory", func(af *m5AbandonFixture) { af.staleSocket(af.jail() + "/run/api.socket") }, "refusing special file"},
		{"socket in another operation's jail", func(af *m5AbandonFixture) {
			other := af.owner + "/persistent-disks/" + af.a.Owner + "/jails/firecracker/" + strings.Repeat("e", 32) + "/root"
			af.dir(other, 0o700)
			af.chown(other, jailUID, jailUID)
			af.staleSocket(other + "/api.socket")
		}, "refusing special file"},
		{"socket in another owner's jail", func(af *m5AbandonFixture) {
			o := strings.Repeat("d", 32)
			j := af.ws + "/fleet/" + o + "/persistent-disks/" + o + "/jails/firecracker/" + o + "/root"
			af.dir(j, 0o700)
			af.staleSocket(j + "/api.socket")
		}, "refusing special file"},
		{"live listener on api.socket", func(af *m5AbandonFixture) {
			os.Remove(af.env.path(af.jail() + "/api.socket"))
			s := af.bindSocket(af.jail()+"/api.socket", jailUID)
			af.t.Cleanup(func() { unix.Close(s) })
		}, "live listener"},
		{"live listener on vsock.sock_52", func(af *m5AbandonFixture) {
			s := af.bindSocket(af.jail()+"/vsock.sock_52", jailUID)
			af.t.Cleanup(func() { unix.Close(s) })
		}, "live listener"},
		{"socket owned by root", func(af *m5AbandonFixture) { af.chown(af.jail()+"/api.socket", 0, 0) }, "differs from a stopped Firecracker jail's"},
		{"socket of another runtime UID than the jail", func(af *m5AbandonFixture) { af.chown(af.jail()+"/api.socket", jailUID+1, jailUID+1) }, "not the jail root's"},
		{"socket of another runtime UID, the jail's GID", func(af *m5AbandonFixture) { af.chown(af.jail()+"/api.socket", jailUID+1, jailUID) }, "not the jail root's"},
		{"device of the jail's UID, another runtime GID", func(af *m5AbandonFixture) { af.chown(af.jail()+"/dev/kvm", jailUID, jailUID+1) }, "not the jail root's"},
		{"socket mode 0755", func(af *m5AbandonFixture) { os.Chmod(af.env.path(af.jail()+"/api.socket"), 0o755) }, "differs from a stopped Firecracker jail's"},
		{"socket hardlinked", func(af *m5AbandonFixture) {
			os.Link(af.env.path(af.jail()+"/api.socket"), af.env.path(af.jail()+"/vsock.sock_52"))
		}, "differs from a stopped Firecracker jail's"},
		{"kvm with an unexpected minor", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/kvm", unix.S_IFCHR, 10, 233, 0o600, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"tun named as null (1:3)", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/net/tun", unix.S_IFCHR, 1, 3, 0o600, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"urandom with an unexpected major", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/urandom", unix.S_IFCHR, 4, 9, 0o600, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"userfaultfd of another major", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/userfaultfd", unix.S_IFCHR, 11, 124, 0o600, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"userfaultfd with another misc minor than this boot's (10:236 is device-mapper's)", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/userfaultfd", unix.S_IFCHR, 10, 236, 0o600, jailUID)
		}, "not this boot's userfaultfd (10:124)"},
		{"this boot lists no userfaultfd", func(af *m5AbandonFixture) { af.misc(" 236 device-mapper\n") }, "lists 0 userfaultfd devices"},
		{"this boot lists userfaultfd twice", func(af *m5AbandonFixture) { af.misc(" 124 userfaultfd\n 125 userfaultfd\n") }, "lists 2 userfaultfd devices"},
		{"this boot's userfaultfd line is unreadable", func(af *m5AbandonFixture) { af.misc("0124 userfaultfd\n") }, "unreadable"},
		{"kvm mode 0666", func(af *m5AbandonFixture) { os.Chmod(af.env.path(af.jail()+"/dev/kvm"), 0o666) }, "differs from a stopped Firecracker jail's"},
		{"kvm as a block device", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/kvm", unix.S_IFBLK, 10, 232, 0o600, jailUID)
		}, "refusing special file"},
		{"kvm as a FIFO", func(af *m5AbandonFixture) {
			os.Remove(af.env.path(af.jail() + "/dev/kvm"))
			unix.Mkfifo(af.env.path(af.jail()+"/dev/kvm"), 0o600)
			af.chown(af.jail()+"/dev/kvm", jailUID, jailUID)
		}, "refusing special file"},
		{"api.socket as a FIFO", func(af *m5AbandonFixture) {
			os.Remove(af.env.path(af.jail() + "/api.socket"))
			unix.Mkfifo(af.env.path(af.jail()+"/api.socket"), 0o700)
			af.chown(af.jail()+"/api.socket", jailUID, jailUID)
		}, "refusing special file"},
		{"kvm device under a socket's name", func(af *m5AbandonFixture) {
			os.Remove(af.env.path(af.jail() + "/vsock.sock"))
			af.device(af.jail()+"/vsock.sock", unix.S_IFCHR, 10, 232, 0o600, jailUID)
		}, "differs from a stopped Firecracker jail's"},
		{"a device node elsewhere in the owner", func(af *m5AbandonFixture) {
			af.device(af.owner+"/persistent/kvm", unix.S_IFCHR, 10, 232, 0o600, jailUID)
		}, "refusing special file"},
		{"a device node in the jail's run directory", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/run/kvm", unix.S_IFCHR, 10, 232, 0o600, jailUID)
		}, "refusing special file"},
		{"setuid device node", func(af *m5AbandonFixture) {
			af.device(af.jail()+"/dev/kvm", unix.S_IFCHR, 10, 232, 0o600, jailUID)
			os.Chmod(af.env.path(af.jail()+"/dev/kvm"), 0o600|os.ModeSetuid)
		}, "special mode bits"},
		{"the guest image differs from the manifest", func(af *m5AbandonFixture) {
			af.file(af.owner+"/checkpoint-captures/"+af.a.Checkpoint+"/memory.bin", "other memory", 0o600)
		}, "differs from the manifest's"},
		{"the guest image differs from the manifest at the same size", func(af *m5AbandonFixture) {
			af.file(af.owner+"/checkpoint-artifacts/"+af.a.Checkpoint+"/root.ext4", "checkpoint root.ext5", 0o600)
		}, "differs from the manifest's"},
		{"a jail disk of another size than the manifest's", func(af *m5AbandonFixture) {
			af.file(af.jail()+"/data.ext4", "checkpoint data.ext4, grown", 0o600)
			af.chown(af.jail()+"/data.ext4", jailUID, jailUID)
		}, "manifest's disk size"},
		{"a guest image over the archive bound outside the bound names", func(af *m5AbandonFixture) {
			big, _ := os.Create(af.env.path(af.jail() + "/vmlinux"))
			big.Truncate(labArchiveMaxBytes + 1)
			big.Close()
		}, "archive bound"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			af := newM5AbandonFixture(t)
			c.edit(af)
			_, _, err := af.planM5()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("plan: %v (want %q)", err, c.want)
			}
			if ok, _ := exists(af.env.path(StateDir + "/" + manifestName)); ok {
				t.Fatal("a refused plan wrote a manifest")
			}
		})
	}
}

// TestM5AbandonInPlaceAsPlanned: an image the plan verified in place that
// vanished before 09a would be neither copied nor verified; 09a refuses
// before its intent, before anything is archived or removed.
func TestM5AbandonInPlaceAsPlanned(t *testing.T) {
	for _, name := range []string{"checkpoint-captures/memory.bin", "checkpoint-artifacts/root.ext4", "jail data.ext4"} {
		t.Run(name, func(t *testing.T) {
			af := newM5AbandonFixture(t)
			sha := af.mustPlanAbandon()
			p := af.owner + "/" + strings.Replace(name, "/", "/"+af.a.Checkpoint+"/", 1)
			if name == "jail data.ext4" {
				p = af.jail() + "/data.ext4"
			}
			// Nothing before 09a compares the abandoned owner's files with
			// the plan (its subtree digest is recorded, not re-compared).
			if err := os.Remove(af.env.path(p)); err != nil {
				t.Fatal(err)
			}
			_, err := af.apply(sha)
			if err == nil || !strings.Contains(err.Error(), "differ from the plan's verified_not_copied") {
				t.Fatalf("apply: %v", err)
			}
			if af.host.lab.unmounts != 0 || !af.host.catalog.DatabaseExists {
				t.Fatal("something was removed after the vanished image")
			}
			if ok, _ := exists(af.env.path(labArchiveTarget())); ok {
				t.Fatal("the lab filesystem was archived without the vanished image")
			}
		})
	}
}

// TestM5AbandonGuestImagesOutsideTheArchiveBound: the guest images are what
// puts the abandoned owner over the 1 GiB archive bound on lab02 (2 GiB root,
// 1 GiB data, 512 MiB memory, twice, plus the jail's disks); verified in
// place, they do not count, and the plan and manifest stay consistent.
func TestM5AbandonGuestImagesOutsideTheArchiveBound(t *testing.T) {
	af := newM5AbandonFixture(t)
	big, err := os.OpenFile(af.env.path(af.jail()+"/root.ext4"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = big.Truncate(labArchiveMaxBytes + 1); err != nil {
		t.Fatal(err)
	}
	big.Close()
	// Only the jail's copy here (hashing three sparse GiB-sized copies
	// would only slow the test): the store's and the capture's are absent.
	for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
		os.Remove(af.env.path(af.owner + "/" + dir + "/" + af.a.Checkpoint + "/root.ext4"))
	}
	art := af.a.Artifacts["root.ext4"]
	art.Bytes = labArchiveMaxBytes + 1
	af.a.Artifacts["root.ext4"] = art
	_, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	rel := abandonJail(workspaceRel+"/fleet", af.a) + "/root.ext4"
	if m.M5.Abandon.InPlace[rel] != m.M5.LabFS[rel].SHA256 || m.M5.LabFS[rel].Size != labArchiveMaxBytes+1 {
		t.Fatalf("jail disk not bound in place: %v", m.M5.Abandon.InPlace)
	}
}

// TestM5AbandonManifestBindsTheSpecials: apply's manifest recheck refuses a
// special file or a verified-in-place path outside the abandoned jail, or a
// manifest without the lists.
func TestM5AbandonManifestBindsTheSpecials(t *testing.T) {
	af := newM5AbandonFixture(t)
	_, m, err := af.planM5()
	if err != nil {
		t.Fatal(err)
	}
	if !m5ManifestConsistent(m) {
		t.Fatal("planned manifest inconsistent")
	}
	orig := *m.M5.Abandon
	for name, edit := range map[string]func(x *AbandonManifest){
		"special moved out of the jail": func(x *AbandonManifest) {
			x.Specials = append([]SpecialFile(nil), orig.Specials...)
			x.Specials[0].Path = workspaceRel + "/fleet/" + af.a.Owner + "/persistent/api.socket"
		},
		"special at the quarantine": func(x *AbandonManifest) { x.Specials = movedSpecials(orig.Specials, af.a.Quarantine+"/fleet") },
		"special of another kind": func(x *AbandonManifest) {
			x.Specials = append([]SpecialFile(nil), orig.Specials...)
			x.Specials[0].Kind = kindCharDevice
		},
		"specials unsorted": func(x *AbandonManifest) {
			x.Specials = append([]SpecialFile(nil), orig.Specials...)
			x.Specials[0], x.Specials[1] = x.Specials[1], x.Specials[0]
		},
		"no special list":  func(x *AbandonManifest) { x.Specials = nil },
		"no in-place list": func(x *AbandonManifest) { x.InPlace = nil },
		"in place elsewhere": func(x *AbandonManifest) {
			x.InPlace = map[string]string{workspaceRel + "/fleet/other/root.ext4": strings.Repeat("a", 64)}
		},
	} {
		x := orig
		edit(&x)
		m.M5.Abandon = &x
		if m5ManifestConsistent(m) {
			t.Fatalf("%s: consistent", name)
		}
	}
}

// TestM5AbandonSpecialsRecheckedAtApply: a special file replaced, removed or
// listened on after the plan, or a jail disk changed, refuses before 02q
// moves anything or before 09a copies.
func TestM5AbandonSpecialsRecheckedAtApply(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(af *m5AbandonFixture)
		want string
	}{
		{"socket replaced (new inode)", func(af *m5AbandonFixture) {
			// Bind the replacement beside the original and rename it over:
			// the original's inode is still allocated when the replacement's
			// is, so the two numbers differ on every filesystem. Removing
			// first lets ext4 (under the container overlay, a TMPDIR on
			// /var/tmp or /root) hand the freed number straight back, and an
			// idle socket at the same device and inode, with the same owner
			// and mode, is by design the planned one (nothing held the old
			// inode, or it could not have been freed).
			p := af.env.path(af.jail() + "/api.socket")
			var before, after unix.Stat_t
			if err := unix.Lstat(p, &before); err != nil {
				af.t.Fatal(err)
			}
			af.staleSocket(af.jail() + "/api.socket.new")
			if err := os.Rename(p+".new", p); err != nil {
				af.t.Fatal(err)
			}
			if err := unix.Lstat(p, &after); err != nil {
				af.t.Fatal(err)
			}
			if after.Ino == before.Ino || after.Dev != before.Dev {
				af.t.Fatalf("replacement socket is not a new inode on the same device (%d:%d, was %d:%d)", after.Dev, after.Ino, before.Dev, before.Ino)
			}
		}, "differ from the plan"},
		{"device removed", func(af *m5AbandonFixture) { os.Remove(af.env.path(af.jail() + "/dev/userfaultfd")) }, "differ from the plan"},
		// A path can be bound only while absent, so a listener after the
		// plan is always a new inode or a new name.
		{"a new listener after the plan", func(af *m5AbandonFixture) {
			s := af.bindSocket(af.jail()+"/vsock.sock_52", jailUID)
			af.t.Cleanup(func() { unix.Close(s) })
		}, "differ from the plan"},
		{"jail disk rewritten (same size)", func(af *m5AbandonFixture) { af.file(af.jail()+"/root.ext4", "checkpoint root.ext5", 0o600) }, "differs from the plan"},
	} {
		t.Run(c.name, func(t *testing.T) {
			af := newM5AbandonFixture(t)
			sha := af.mustPlanAbandon()
			c.edit(af)
			_, err := af.apply(sha)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("apply: %v (want %q)", err, c.want)
			}
			if af.host.lab.unmounts != 0 || !af.host.catalog.DatabaseExists {
				t.Fatal("something was removed after the drift")
			}
			if ok, _ := exists(af.env.path(labArchiveTarget())); ok {
				t.Fatal("the lab filesystem was archived after the drift")
			}
		})
	}
}

// TestSpecialsIdle exercises the probe on real inodes: a held device, a
// process working inside the jail, a bound datagram socket and a live
// listener refuse; stale ones pass. The tree is on the container's overlay
// (/var/tmp): a tmpfs /tmp is nodev, where a device node cannot be opened.
func TestSpecialsIdle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required for device nodes")
	}
	base, err := os.MkdirTemp("/var/tmp", "specials-")
	if err != nil {
		t.Skip("no /var/tmp", err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	jail := filepath.Join(base, "root")
	os.MkdirAll(filepath.Join(jail, "dev"), 0o700)
	dev := filepath.Join(jail, "dev", "urandom")
	if err := unix.Mknod(dev, unix.S_IFCHR|0o600, int(unix.Mkdev(1, 9))); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(jail, "api.socket")
	bind := func(typ int, listen bool) int {
		s, err := unix.Socket(unix.AF_UNIX, typ|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(sock)
		if err = unix.Bind(s, &unix.SockaddrUnix{Name: sock}); err != nil {
			t.Fatal(err)
		}
		if listen {
			if err = unix.Listen(s, 1); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	probes := func() ([]specialProbe, map[[2]uint64]bool) {
		var out []specialProbe
		for _, p := range []string{dev, sock} {
			var st unix.Stat_t
			if err := unix.Lstat(p, &st); err != nil {
				t.Fatal(err)
			}
			kind := kindCharDevice
			if p == sock {
				kind = kindSocket
			}
			out = append(out, specialProbe{path: p, kind: kind, dev: uint64(st.Dev), ino: st.Ino})
		}
		dirs := map[[2]uint64]bool{}
		for _, d := range []string{jail, filepath.Join(jail, "dev")} {
			id, _ := statID(d)
			dirs[id] = true
		}
		return out, dirs
	}
	unix.Close(bind(unix.SOCK_STREAM, true))
	p, dirs := probes()
	if err := specialsIdle(jail, dirs, p); err != nil {
		t.Fatalf("stale socket and unheld device: %v", err)
	}
	t.Run("device held open", func(t *testing.T) {
		f, err := os.Open(dev)
		if err != nil {
			t.Skip("device cannot be opened here:", err)
		}
		defer f.Close()
		if err := specialsIdle(jail, dirs, p); err == nil || !strings.Contains(err.Error(), "holds the abandoned jail's device") {
			t.Fatalf("held device: %v", err)
		}
	})
	t.Run("process working in the jail", func(t *testing.T) {
		cmd := exec.Command("sleep", "30")
		cmd.Dir = filepath.Join(jail, "dev")
		if err := cmd.Start(); err != nil {
			t.Skip(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		if err := specialsIdle(jail, dirs, p); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("process %d has its cwd inside", cmd.Process.Pid)) {
			t.Fatalf("process in the jail: %v", err)
		}
	})
	t.Run("live listener", func(t *testing.T) {
		s := bind(unix.SOCK_STREAM, true)
		defer unix.Close(s)
		p, dirs := probes()
		if err := specialsIdle(jail, dirs, p); err == nil || !strings.Contains(err.Error(), "live listener") {
			t.Fatalf("listener: %v", err)
		}
	})
	t.Run("bound datagram socket", func(t *testing.T) {
		s := bind(unix.SOCK_DGRAM, false)
		defer unix.Close(s)
		p, dirs := probes()
		if err := specialsIdle(jail, dirs, p); err == nil || !strings.Contains(err.Error(), "did not refuse") {
			t.Fatalf("datagram: %v", err)
		}
	})
	t.Run("socket replaced by another inode", func(t *testing.T) {
		p, dirs := probes()
		// Bind the replacement beside the original and rename it over, so
		// the overlay cannot recycle the original's inode number.
		s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err = unix.Bind(s, &unix.SockaddrUnix{Name: sock + ".new"}); err != nil {
			t.Fatal(err)
		}
		unix.Close(s)
		if err = os.Rename(sock+".new", sock); err != nil {
			t.Fatal(err)
		}
		if err := specialsIdle(jail, dirs, p); err == nil || !strings.Contains(err.Error(), "was replaced") {
			t.Fatalf("replaced: %v", err)
		}
	})
}

// TestRevokedNodeExitForms: the revoked node unit is accepted as systemd
// still holding the exit 77, or as the collected unit M-A observed (no exec
// status at all); never as a recorded exit 0, a signal or a restart.
func TestRevokedNodeExitForms(t *testing.T) {
	// `systemctl show agents-cloud-node.service --property=...` on lab02
	// after the M-A revoke (observe-tunnel-closed, 08:59:28Z: inactive/dead,
	// MainPID=0, NRestarts=0, ExecMainStartTimestamp empty): the collected
	// form.
	collected, err := parseUnitDetail([]byte("Result=success\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\nExecMainPID=0\nExecMainStartTimestampMonotonic=0\n"))
	if err != nil {
		t.Fatal(err)
	}
	held, err := parseUnitDetail([]byte("Result=success\nNRestarts=0\nExecMainCode=1\nExecMainStatus=77\nExecMainPID=174251\nExecMainStartTimestampMonotonic=376859850415\n"))
	if err != nil {
		t.Fatal(err)
	}
	if revokedNodeExit(collected) != "collected" || revokedNodeExit(held) != "exit-77" {
		t.Fatalf("forms %q %q", revokedNodeExit(collected), revokedNodeExit(held))
	}
	if _, err := parseUnitDetail([]byte("Result=success\nNRestarts=0\nExecMainCode=1\nExecMainStatus=77\n")); err == nil {
		t.Fatal("a partial show accepted")
	}
	for name, d := range map[string]UnitDetail{
		"exit 0 held":            {Result: "success", ExecMainCode: 1, ExecMainStatus: 0, ExecMainPID: 9, ExecMainStartMonotonic: 5},
		"SIGTERM held":           {Result: "success", ExecMainCode: 2, ExecMainStatus: 15, ExecMainPID: 9, ExecMainStartMonotonic: 5},
		"exec status zero, ran":  {Result: "success", ExecMainStartMonotonic: 5},
		"exec status zero, pid":  {Result: "success", ExecMainPID: 9},
		"collected but restarts": {Result: "success", NRestarts: 1},
		"collected but failed":   {Result: "exit-code"},
		"77 after a restart":     {Result: "success", ExecMainCode: 1, ExecMainStatus: 77, NRestarts: 1},
	} {
		if got := revokedNodeExit(d); got != "" {
			t.Fatalf("%s accepted as %q", name, got)
		}
	}

	t.Run("collected form plans with the marker", func(t *testing.T) {
		mf := newM5Fixture(t)
		mf.host.lab.details[NodeUnit] = collected
		sha, m, err := mf.planM5()
		if err != nil {
			t.Fatal(err)
		}
		if m.M5.RevokedExit != "collected" || !m.M5.RevokedSeen {
			t.Fatalf("manifest %q %v", m.M5.RevokedExit, m.M5.RevokedSeen)
		}
		if _, err = mf.apply(sha); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("collected form without the marker refuses", func(t *testing.T) {
		mf := newM5Fixture(t)
		mf.host.lab.details[NodeUnit] = collected
		os.Remove(mf.env.path(NodeState + "/revoked.json"))
		if _, _, err := mf.planM5(); err == nil || !strings.Contains(err.Error(), "revoked.json") {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("abandon plan with the collected node unit", func(t *testing.T) {
		af := newM5AbandonFixture(t)
		af.host.lab.details[NodeUnit] = collected
		if _, m, err := af.planM5(); err != nil || m.M5.RevokedExit != "collected" {
			t.Fatalf("plan: %v", err)
		}
	})
	t.Run("apply refuses a manifest whose form does not match its detail", func(t *testing.T) {
		mf := newM5Fixture(t)
		_, m, err := mf.planM5()
		if err != nil {
			t.Fatal(err)
		}
		if !m5ManifestConsistent(m) {
			t.Fatal("planned manifest inconsistent")
		}
		m.M5.RevokedExit = "collected"
		if m5ManifestConsistent(m) {
			t.Fatal("a mislabeled exit form is consistent")
		}
		m.M5.RevokedExit = ""
		if m5ManifestConsistent(m) {
			t.Fatal("a revoked manifest without an exit form is consistent")
		}
	})
}

// TestProcessGuardNamesTheTunnel: a process in the forwarding account's
// session still refuses, and the refusal says which session to close.
func TestProcessGuardNamesTheTunnel(t *testing.T) {
	mf := newM5Fixture(t)
	mf.host.extra = append(mf.host.extra, Process{PID: 176656, PPID: 1, UIDs: []uint32{0, 0, 0, 0}, GIDs: []uint32{0, 0, 0, 0}, Exe: "/usr/sbin/sshd",
		Cmdline: []string{"sshd: " + ForwardUser}, Cgroup: fmt.Sprintf("/user.slice/user-%d.slice/session-12.scope", ForwardUID)})
	_, _, err := mf.planM5()
	if err == nil || !strings.Contains(err.Error(), "refusing owned or unexpected process 176656") || !strings.Contains(err.Error(), "control-plane tunnel is still open") {
		t.Fatalf("plan: %v", err)
	}
}
