package nodeteardown

import (
	"context"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRetainedJournal(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	result, err := f.apply()
	if err != nil || result.Status != StatusApplied || result.Receipt == nil {
		t.Fatal(result.Status, err)
	}
	r := *result.Receipt
	raw, err := EncodeReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	o := retainedObservation{Journals: []retainedJournal{{f.planSHA, f.planBytes, raw}}, Anchors: r.Anchors, Targets: map[string]Identity{}}
	for _, a := range r.Archived {
		o.Targets[a.To] = a.Identity
	}
	pins := []retainedPin{{f.planSHA, FileSHA256(raw)}}
	root := f.host(fxData)
	data, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	check := func(t *testing.T, ctx context.Context, want bool) {
		t.Helper()
		if (inspectRetainedJournals(ctx, int(data.Fd()), f.plan.Host, pins, o) != nil) != want {
			t.Fatalf("expected match %v", want)
		}
	}
	// The fixture describes mount 42. A different mount can expose
	// the same device, inode and complete journal bytes.
	actual, err := statxMountID(int(data.Fd()), "")
	if err != nil {
		t.Fatal(err)
	}
	oldMount := mountIDAt
	defer func() { mountIDAt = oldMount }()
	projected := uint64(43)
	mountIDAt = func(fd int, name string) (uint64, error) {
		id, err := statxMountID(fd, name)
		if err == nil && id == actual {
			return projected, nil
		}
		return id, err
	}
	t.Run("other DATA mount", func(t *testing.T) { check(t, t.Context(), false) })
	projected = 42
	check(t, t.Context(), true)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	check(t, canceled, false)
	parent := root + "/" + JournalDirName
	dir := parent + "/" + f.planSHA
	steps := dir + "/steps"
	intent := steps + "/" + stepName(f.plan.Actions[0], "intent")
	resultFile := steps + "/" + stepName(f.plan.Actions[len(f.plan.Actions)-1], "result")
	stamp := func() []retainedJournalStamp {
		return inspectRetainedJournals(t.Context(), int(data.Fd()), f.plan.Host, pins, o)
	}
	before := stamp()
	if len(before) == 0 || !slices.Equal(before, stamp()) {
		t.Fatal("unstable journal")
	}
	b, err := os.ReadFile(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(intent+".new", b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(intent+".new", intent); err != nil {
		t.Fatal(err)
	}
	if after := stamp(); after == nil || slices.Equal(before, after) {
		t.Fatal("same bytes replaced")
	}
	for _, file := range []string{dir + "/plan.json", dir + "/receipt.json", intent, resultFile} {
		t.Run(file[len(dir)+1:], func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			old, err := os.ReadFile(file)
			must(err)
			must(os.Rename(file, root+"/saved"))
			check(t, t.Context(), false)
			must(os.Symlink(root+"/saved", file))
			check(t, t.Context(), false)
			must(os.Remove(file))
			must(os.Link(root+"/saved", file))
			check(t, t.Context(), false)
			must(os.Remove(file))
			must(os.WriteFile(file, append(old, ' '), 0600))
			check(t, t.Context(), false)
			old[len(old)/2] ^= 1
			must(os.WriteFile(file, old, 0600))
			check(t, t.Context(), false)
			must(os.Remove(file))
			must(os.Rename(root+"/saved", file))
			must(os.Chmod(file, 0640))
			check(t, t.Context(), false)
			must(os.Chmod(file, 0600))
			check(t, t.Context(), true)
		})
	}
	for _, path := range []string{parent, dir, steps} {
		if err := os.Mkdir(path+"/extra", 0700); err != nil {
			t.Fatal(err)
		}
		check(t, t.Context(), false)
		if err := os.Remove(path + "/extra"); err != nil {
			t.Fatal(err)
		}
		check(t, t.Context(), true)
	}
	// Moving a protected archived payload into a journal slot must
	// refuse even before opening the misplaced inode.
	for _, a := range r.Archived {
		id := a.Identity
		if id.Type != "file" || id.Device != f.plan.Host.DataDevice {
			continue
		}
		target := f.host(a.To)
		if err := os.Chown(target, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0600); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if _, err = unix.InotifyAddWatch(fd, target, unix.IN_OPEN|unix.IN_ACCESS); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(target, intent); err != nil {
			t.Fatal(err)
		}
		check(t, t.Context(), false)
		var events [4096]byte
		if _, err = unix.Read(fd, events[:]); err != unix.EAGAIN {
			t.Fatal("opened displaced archive", err)
		}
		return
	}
	t.Fatal("no eligible archived file")
}
