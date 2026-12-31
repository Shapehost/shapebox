//go:build integration && ops19lab && linux && amd64

package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// All children have fixed single-component names. Refuse symlinks, mount
// crossings below the private directory and existing output files.
func guestLabOpen(t *testing.T, dir int, name string, flags int) *os.File {
	t.Helper()
	how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK), Resolve: unix.RESOLVE_NO_SYMLINKS}
	if dir != unix.AT_FDCWD {
		how.Resolve |= unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
	}
	if flags&unix.O_CREAT != 0 {
		how.Mode = 0600
		how.Flags |= unix.O_EXCL
	}
	fd, err := unix.Openat2(dir, name, &how)
	if err != nil {
		t.Fatal("cannot open private recovery fixture", err)
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	want := uint32(unix.S_IFREG | 0600)
	if flags&unix.O_DIRECTORY != 0 {
		want = unix.S_IFDIR | 0700
	}
	if unix.Fstat(fd, &st) != nil || st.Mode != want || int(st.Uid) != os.Geteuid() ||
		(flags&unix.O_DIRECTORY == 0 && st.Nlink != 1) {
		f.Close()
		t.Fatal("unsafe recovery fixture owner, type, mode or link count")
	}
	return f
}

func guestLabRead(t *testing.T, dir int, name string, pin string, disk bool) []byte {
	t.Helper()
	var before, after unix.Stat_t
	if unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil || before.Mode != unix.S_IFREG|0600 ||
		before.Size <= 0 || (disk && before.Size != 128<<20) || (!disk && before.Size > 1024) {
		t.Fatal("unexpected recovery input type or size")
	}
	f := guestLabOpen(t, dir, name, unix.O_RDONLY)
	defer f.Close()
	raw := make([]byte, before.Size)
	if _, err := io.ReadFull(f, raw); err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin ||
		unix.Fstat(int(f.Fd()), &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		before.Size != after.Size || before.Ctim != after.Ctim {
		t.Fatal("changed or unpinned recovery input")
	}
	return raw
}

func guestLabWrite(t *testing.T, dir int, name string, data []byte) {
	t.Helper()
	f := guestLabOpen(t, dir, name, unix.O_CREAT|unix.O_RDWR)
	defer func() {
		if err := f.Close(); err != nil {
			t.Fatal("cannot close handoff output")
		}
	}()
	if _, err := f.Write(data); err != nil || f.Sync() != nil {
		t.Fatal("cannot persist recovery handoff")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, int64(len(data))+1))
	sum := sha256.Sum256(data)
	if err != nil || n != int64(len(data)) || !bytes.Equal(h.Sum(nil), sum[:]) {
		t.Fatal("recovery handoff readback mismatch")
	}
}

// CheckScheduledFencedGuestDisks produces private inputs for a separate,
// disposable boot. No guest launch or installed qualification happens here.
func CheckScheduledFencedGuestDisks(t *testing.T, worker RecoveryWorker) {
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_DISKS") != "1" {
		t.Skip("requires explicit disposable guest-disk recovery")
	}
	root := os.Getenv("SHAPEBOX_SCRATCH")
	if worker == nil || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getegid() == 0 || os.Getgid() != os.Getegid() ||
		!filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" ||
		flag.Lookup("test.run").Value.String() != "^TestScheduledFencedGuestDisks$" ||
		flag.Lookup("test.skip").Value.String() != "" {
		t.Fatal("requires exact unfiltered guest fixture, private scratch and unprivileged user")
	}
	dir := guestLabOpen(t, unix.AT_FDCWD, root, unix.O_RDONLY|unix.O_DIRECTORY)
	defer dir.Close()
	fd := int(dir.Fd())
	const pending, result = "ops19-handoff.partial", "ops19-handoff"
	for _, name := range []string{pending, result} {
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			t.Fatal("recovery output must be absent")
		}
	}
	g := recoveryGuest{pin: os.Getenv("SHAPEBOX_OPS19_ARTIFACTS_SHA256")}
	raw := guestLabRead(t, fd, "ops19-artifacts.json", g.pin, false)
	if json.Unmarshal(raw, &g.pins) != nil || !g.pins.Valid() || g.pins.Initrd == "" || g.pins.RootFS == g.pins.DataDisk {
		t.Fatal("invalid recovery artifact pins")
	}
	if canonical, err := json.Marshal(g.pins); err != nil || !bytes.Equal(canonical, raw) {
		t.Fatal("expected canonical recovery artifact pins")
	}
	g.disks[0] = guestLabRead(t, fd, "ops19-root.ext4", g.pins.RootFS, true)
	g.disks[1] = guestLabRead(t, fd, "ops19-data.ext4", g.pins.DataDisk, true)
	for i, disk := range g.disks {
		clean, err := hostruntime.RecoveryFixtureExt4(disk)
		if err != nil || !clean.Valid() {
			t.Fatal("unsupported or unclean guest disk")
		}
		g.clean[i] = clean
	}
	if g.clean[0].UUID == g.clean[1].UUID {
		t.Fatal("duplicate guest filesystem identity")
	}

	// Wait for the subtest, including cluster and worker cleanup. A filtered,
	// skipped or failed recovery may never publish a boot handoff.
	completed := false
	if !t.Run("fixture", func(t *testing.T) {
		checkScheduledFencedDiskRecovery(t, worker, &g)
		completed = !t.Skipped()
	}) || !completed || g.command == nil || g.backup == "" {
		t.Fatal("incomplete guest recovery")
	}
	spec, err := g.command.PublicationRestoreSpec()
	var pins hostruntime.RuntimeArtifacts
	if err != nil || spec.Restore.NetworkMode != "isolated_no_nic" ||
		json.Unmarshal(g.command.Artifacts, &pins) != nil || pins != g.pins ||
		spec.Source.Snapshot.Root.SHA256 != pins.RootFS || spec.Source.Snapshot.Data.SHA256 != pins.DataDisk ||
		fmt.Sprintf("%x", sha256.Sum256(g.disks[0])) != pins.RootFS || fmt.Sprintf("%x", sha256.Sum256(g.disks[1])) != pins.DataDisk {
		t.Fatal("recovered guest differs from the selected inputs")
	}
	args, err := spec.Restore.Identity.KernelArgs()
	identity, parseErr := guestbootstrap.ParseKernelArgs(args)
	if err != nil || parseErr != nil || identity == nil || *identity != spec.Restore.Identity {
		t.Fatal("invalid recovered guest identity")
	}
	receipt, err := json.Marshal(map[string]any{
		"version": 1, "scope": "disposable_scheduled_fenced_disk_fixture",
		"simulated":    []string{"source_runtime", "shutdown", "qualification", "helper"},
		"guest_booted": false, "installed_recovery": false,
		"backup_manifest_sha256": g.backup, "artifacts_sha256": g.pin, "artifacts": pins,
		"publication_id": spec.Source.PublicationID, "publication_manifest_sha256": spec.Source.PublicationManifestSHA256,
		"snapshot_manifest_sha256": spec.Restore.ManifestSHA256, "command_sha256": g.command.SHA256(),
		"network_mode": spec.Restore.NetworkMode, "restore_identity": identity, "kernel_args": args,
	})
	if err != nil || len(receipt) > 4096 {
		t.Fatal("invalid handoff size")
	}
	if unix.Mkdirat(fd, pending, 0700) != nil {
		t.Fatal("cannot reserve recovery handoff directory")
	}
	stage := guestLabOpen(t, fd, pending, unix.O_RDONLY|unix.O_DIRECTORY)
	defer stage.Close()
	guestLabWrite(t, int(stage.Fd()), "root.ext4", g.disks[0])
	guestLabWrite(t, int(stage.Fd()), "data.ext4", g.disks[1])
	guestLabWrite(t, int(stage.Fd()), "handoff.json", receipt)
	if stage.Sync() != nil || unix.Renameat2(fd, pending, fd, result, unix.RENAME_NOREPLACE) != nil || dir.Sync() != nil {
		t.Fatal("unconfirmed recovery handoff")
	}
	t.Logf("disposable recovery handoff sha256=%x guest_booted=false", sha256.Sum256(receipt))
}
