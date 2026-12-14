package nodeteardown

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRetainedArchives(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	result, err := f.apply()
	if err != nil || result.Status != StatusApplied || result.Receipt == nil {
		t.Fatal(result.Status, err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := *result.Receipt
	raw, err := EncodeReceipt(r)
	must(err)
	o := retainedObservation{Journals: []retainedJournal{{f.planSHA, f.planBytes, raw}}, Anchors: r.Anchors, Targets: map[string]Identity{}}
	for _, a := range r.Archived {
		o.Targets[a.To] = a.Identity
	}
	pins := []retainedPin{{f.planSHA, FileSHA256(raw)}}
	root, err := openFS(f.root, 0)
	must(err)
	defer root.close()
	// This fixture records the same synthetic mount number for the whole
	// temporary tree. Exercise statx itself before translating that number.
	oldMount := mountIDAt
	defer func() { mountIDAt = oldMount }()
	live, err := statxMountID(root.root, "")
	must(err)
	mountIDAt = func(fd int, name string) (uint64, error) {
		id, err := statxMountID(fd, name)
		if err == nil && id == live {
			return 42, nil
		}
		return id, err
	}
	check := func(t *testing.T, want bool) {
		t.Helper()
		if retainedArchivesMatch(t.Context(), f.env, root, f.plan.Host, pins, o) != want {
			t.Fatalf("expected match %v", want)
		}
	}
	// Monitor the original inodes. Reading metadata must never open the
	// archived destinations, even when they are ordinary readable files.
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	must(err)
	defer unix.Close(fd)
	var regular string
	for _, a := range r.Archived {
		if a.Identity.Type == "file" {
			regular = a.To
		}
		_, err := unix.InotifyAddWatch(fd, f.host(a.To), unix.IN_OPEN|unix.IN_ACCESS|unix.IN_DONT_FOLLOW)
		must(err)
	}
	if regular == "" {
		t.Fatal("missing archived regular file")
	}
	check(t, true)
	if n, err := unix.Read(fd, make([]byte, 8192)); err != unix.EAGAIN || n > 0 {
		t.Fatal("archive destination opened", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if retainedArchivesMatch(ctx, f.env, root, f.plan.Host, pins, o) || retainedArchivesMatch(t.Context(), f.env, root, f.plan.Host, nil, o) {
		t.Fatal("missing authority")
	}
	for _, a := range r.Anchors {
		t.Run(a.Root, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			anchor := f.host(a.Path)
			owner := anchor + "/" + AnchorOwnerName
			for _, name := range []string{AnchorPrefix + "bad", AnchorPrefix + f.planSHA + ".creating", ".agents-cloud-recovery-old", ".agents-cloud-teardown-old", ".recovery-legacy"} {
				path := f.host(a.Root + "/" + name)
				must(os.Symlink("/absent", path))
				check(t, name == ".recovery-legacy" && a.Root != fxData)
				must(os.Remove(path))
			}
			must(os.Mkdir(anchor+"/unexpected", 0700))
			check(t, false)
			must(os.Remove(anchor + "/unexpected"))
			must(os.Chmod(anchor, 0750))
			check(t, false)
			must(os.Chmod(anchor, 0700))
			must(os.Chown(anchor, 0, 1))
			check(t, false)
			must(os.Chown(anchor, 0, 0))
			raw, err := os.ReadFile(owner)
			must(err)
			must(os.Rename(owner, anchor+".saved"))
			check(t, false)
			must(os.Symlink(anchor+".saved", owner))
			check(t, false)
			must(os.Remove(owner))
			must(os.Link(anchor+".saved", owner))
			check(t, false)
			must(os.Remove(owner))
			must(os.WriteFile(owner, append(raw, ' '), 0600))
			check(t, false)
			must(os.WriteFile(owner, raw, 0600))
			must(os.Chmod(owner, 0640))
			check(t, false)
			must(os.Remove(owner))
			must(os.Rename(anchor+".saved", owner))
			must(os.Rename(anchor, anchor+".saved"))
			must(os.Symlink(anchor+".saved", anchor))
			check(t, false)
			must(os.Remove(anchor))
			must(os.Rename(anchor+".saved", anchor))
			check(t, true)
		})
	}
	target := f.host(regular)
	before := f.stat(regular)
	saved := f.host("/saved")
	must(os.Rename(target, saved))
	check(t, false)
	must(os.Symlink(saved, target))
	check(t, false)
	must(os.Remove(target))
	must(os.Link(saved, target))
	check(t, false)
	must(os.Remove(target))
	must(os.Rename(saved, target))
	must(os.Chmod(target, os.FileMode(before.Mode&0777)^0100))
	check(t, false)
	must(os.Chmod(target, os.FileMode(before.Mode&0777)))
	check(t, true)
	for _, m := range []string{r.Anchors[0].Path, regular, regular + "/inside", "/unsafe/../mount"} {
		f.mounts = []string{m}
		check(t, false)
	}
	f.mounts = []string{"/", r.Anchors[0].Path + "-unrelated"}
	check(t, true)
	// The last UUID callback can expose a newly mounted destination, and
	// either callback can invalidate the root or DATA before the walk.
	for _, tc := range []string{"mount after UUID", "root after UUID", "root after mounts", "DATA after mounts", "replace DATA after mounts"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			env := f.env
			afterUUID := tc == "mount after UUID" || tc == "root after UUID"
			uuids, listings := 0, 0
			mounts := f.mounts
			change := func() {
				t.Helper()
				switch tc {
				case "mount after UUID":
					mounts = []string{regular + "/inside"}
				case "root after UUID", "root after mounts":
					must(os.Chmod(f.root, 0777))
					t.Cleanup(func() { must(os.Chmod(f.root, 0755)) })
				case "DATA after mounts":
					must(os.Chmod(f.host(fxData), 0755))
					t.Cleanup(func() { must(os.Chmod(f.host(fxData), 0700)) })
				case "replace DATA after mounts":
					path := f.host(fxData)
					must(os.Rename(path, path+".old"))
					t.Cleanup(func() { must(os.Rename(path+".old", path)) })
					must(os.Mkdir(path, 0700))
					t.Cleanup(func() { must(os.Remove(path)) })
				}
			}
			env.FilesystemUUID = func(fd int) (string, error) {
				uuids++
				uuid, err := f.env.FilesystemUUID(fd)
				if uuids == 2 && afterUUID {
					change()
				}
				return uuid, err
			}
			env.Mounts = func() ([]string, error) {
				listings++
				if listings == 2 && !afterUUID {
					change()
				}
				return mounts, nil
			}
			if retainedArchivesMatch(t.Context(), env, root, f.plan.Host, pins, o) || uuids != 2 || listings != 2 {
				t.Fatalf("missed final callback change or refused early: %d UUID reads, %d mount lists", uuids, listings)
			}
		})
		check(t, true)
	}
	first := inspectRetainedArchives(t.Context(), f.env, root, f.plan.Host, pins, o)
	if len(first) != 4+2*len(r.Anchors)+len(o.Targets) {
		t.Fatal("missing archive stamps")
	}
	mounts := f.env.Mounts
	f.env.Mounts = func() ([]string, error) { return nil, unix.EIO }
	check(t, false)
	calls := 0
	f.env.Mounts = func() ([]string, error) {
		calls++
		if calls == 2 {
			// Substitute a byte-identical owner between the two walks.
			owner := f.host(r.Anchors[0].Path + "/" + AnchorOwnerName)
			content, err := os.ReadFile(owner)
			must(err)
			must(os.WriteFile(saved, content, 0600))
			must(os.Rename(saved, owner))
		}
		return mounts()
	}
	check(t, false)
	if calls != 2 {
		t.Fatal("second walk not exercised")
	}
	f.env.Mounts = mounts
	second := inspectRetainedArchives(t.Context(), f.env, root, f.plan.Host, pins, o)
	if second == nil || maps.Equal(first, second) {
		t.Fatal("replacement not visible across inspections")
	}
	check(t, true)
	f.live(func(h *liveHost) { h.FilesystemUUID = "00000000-0000-0000-0000-000000000001" })
	check(t, false)
	f.live(func(*liveHost) {})
	old := mountIDAt
	mountIDAt = func(int, string) (uint64, error) { return 43, nil }
	check(t, false)
	mountIDAt = old
	check(t, true)
	// A moved payload masquerading as an owner must be rejected before
	// opening it, even if its contents and permissions exactly match.
	owner := filepath.Join(filepath.Dir(target), AnchorOwnerName)
	content, err := os.ReadFile(owner)
	must(err)
	must(os.WriteFile(target, content, 0600))
	must(os.Chmod(target, 0600))
	must(os.Chown(target, 0, 0))
	must(os.Rename(target, owner))
	aliasFD, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	must(err)
	defer unix.Close(aliasFD)
	_, err = unix.InotifyAddWatch(aliasFD, owner, unix.IN_OPEN|unix.IN_ACCESS)
	must(err)
	check(t, false)
	if n, err := unix.Read(aliasFD, make([]byte, 8192)); err != unix.EAGAIN || n > 0 {
		t.Fatal("moved payload opened", n, err)
	}
}
