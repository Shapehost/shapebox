package nodeteardown

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Root ownership is part of RecoveryRootDescriptor.Valid. All filesystem
// objects, including the actual directory locked below, are private fixtures.
func TestPairedRootCaptureLocked(t *testing.T) {
	requireRoot(t)
	const data = "/data"
	const ws = "/data/nested/work"
	for _, tc := range []string{"valid", "no lock", "unlocked", "shared", "contended", "wrong mount", "wrong data", "unsafe mode", "symlink", "replace data", "replace ancestor", "replace workspace"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root := t.TempDir()
			must(os.MkdirAll(root+ws, 0700))
			fs, err := openFS(root, 0)
			must(err)
			defer fs.close()
			fd, err := fs.openDir(data)
			must(err)
			held := os.NewFile(uintptr(fd), data)
			defer held.Close()
			must(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
			var st unix.Stat_t
			must(unix.Fstat(fd, &st))
			mount, err := statxMountID(fd, "")
			must(err)
			host := Host{DataDir: data, DataDevice: st.Dev, DataInode: st.Ino, MountID: strconv.FormatUint(mount, 10)}
			p := planner{ctx: t.Context(), fs: fs, layout: serviceinstall.TeardownLayout{DataDir: data},
				env:          Environment{heldData: held, Mounts: func() ([]string, error) { return []string{"/"}, nil }},
				unattributed: []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}}}
			initial, err := p.pinPairedRoot(host, ws)
			must(err)
			defer initial.close()
			if len(initial.descriptor.Components) != 2 || initial.descriptor.Components[1].Path != ws || initial.descriptor.SHA256() == "" {
				t.Fatal("incomplete descriptor")
			}
			second, err := fs.openDir(data)
			must(err)
			competitor := os.NewFile(uintptr(second), data)
			defer competitor.Close()
			if err := unix.Flock(second, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Fatal("planner lock lost", err)
			}
			switch tc {
			case "no lock":
				p.env.heldData = nil
			case "unlocked":
				must(unix.Flock(fd, unix.LOCK_UN))
			case "shared":
				must(unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
			case "contended":
				p.env.heldData = competitor
			case "wrong mount":
				host.MountID = "0"
			case "wrong data":
				host.DataInode++
			case "unsafe mode":
				must(os.Chmod(root+ws, 0770))
			case "symlink":
				must(os.Rename(root+ws, root+ws+"-old"))
				must(os.Symlink("work-old", root+ws))
			case "replace data", "replace ancestor", "replace workspace":
				name := map[string]string{"replace data": data, "replace ancestor": "/data/nested", "replace workspace": ws}[tc]
				must(os.Rename(root+name, root+name+"-old"))
				must(os.MkdirAll(root+ws, 0700))
			}
			next, err := p.pinPairedRoot(host, ws)
			if next != nil {
				defer next.close()
			}
			if tc == "unlocked" || tc == "shared" {
				// Neither the independent probe nor the borrowed descriptor
				// may leave a new exclusive lock behind on refusal.
				mode := unix.LOCK_SH
				if tc == "unlocked" {
					mode = unix.LOCK_EX
				}
				must(unix.Flock(second, mode|unix.LOCK_NB))
			}
			switch tc {
			case "valid":
				must(err)
				if initial.descriptor.SHA256() != next.descriptor.SHA256() {
					t.Fatal("stable pin changed")
				}
			case "replace ancestor", "replace workspace":
				must(err)
				if initial.descriptor.SHA256() == next.descriptor.SHA256() {
					t.Fatal("replacement matched held pins")
				}
			default:
				if next != nil || !errors.Is(err, errInventoryPreview) {
					t.Fatal("unsafe descriptor admitted", err)
				}
			}
		})
	}
}

func TestPairedPlannerKeepsBlockersAndLock(t *testing.T) {
	f := newFixture(t, fixtureOptions{workspace: true})
	f.complete()
	const ws = fxData + "/runtime"
	f.mkdir(ws, 0700, 0, 0)
	f.mkdir(ws+"/paired-snapshots", 0700, 0, 0)
	f.mkdir(ws+"/snapshot-restores", 0700, 0, 0)
	f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
	before := f.mustBuild()
	if before.Applicable || len(before.Unattributed) != 2 || !hasUnattributed(before, ws+"/paired-snapshots", ReasonInventoryRequired) || !hasUnattributed(before, ws+"/snapshot-restores", ReasonInventoryRequired) {
		t.Fatal(before.Unattributed)
	}
	reviewed := false
	after, err := buildWithLockedReview(t.Context(), f.env, Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64)}, func(p *planner, host Host, revalidate func() bool) error {
		reviewed = true
		if !revalidate() {
			t.Fatal("unchanged blocked plan failed revalidation")
		}
		if err := os.WriteFile(f.host(serviceinstall.TeardownConfigRoot+"/smoke-profile.json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		if revalidate() {
			t.Fatal("accepted drift in installed profile during review")
		}
		if host.DataDir != fxData || p.env.heldData == nil {
			t.Fatal("missing planner DATA")
		}
		if other, e := serviceinstall.LockInstallData(f.host(fxData)); e == nil {
			other.Close()
			t.Fatal("lock released before review")
		}
		return nil
	})
	if err != nil || !reviewed || after.Applicable || before.Digest != after.Digest {
		t.Fatal("review changed plan", err)
	}
	lock, err := serviceinstall.LockInstallData(f.host(fxData))
	if err != nil {
		t.Fatal("planner lock leaked", err)
	}
	lock.Close()
}
