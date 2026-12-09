//go:build linux

package hostruntime

// TST-142: the ordinary cleanup shard-tree reader (ordinaryCleanupShardTree)
// refuses a symlink, a FIFO or a hard link at each component on its own.
// The SEC-82 hostile-record cases and the refused phase of
// TestSEC86HelperReadersCloseDescriptors plant the change after the expected
// inventory was pinned, so they also pass when only the comparison with that
// inventory (disposalMetadataMatches) notices the changed metadata. Here no
// inventory is pinned: each fixture is built with the hostile entry already
// in place and the reader is called once on it. The same layout with a
// regular entry is read first as a control, so a refusal comes from the
// planted entry and not from the rest of the fixture.
//
// Where the reader can follow a symlink at all, the link points at a sibling
// beneath the same directory descriptor, so a reader that resolved links
// would read a valid tree rather than fail RESOLVE_BENEATH.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// tst142Sibling is a second well-formed shard id, the target of a symlinked
// shard directory.
const tst142Sibling = "fedcba9876543210fedcba9876543210"

type tst142Fixture struct {
	root, family, shard, files string
	kind                       string
}

// tst142Build lays out one shard the reader accepts: a checkpoint shard
// (checkpoint-artifacts/<id>/{manifest.json,root.ext4,data.ext4}) or an
// original disk shard (persistent-disks/<id>/jails/firecracker/<id>/root/
// with root.ext4, data.ext4, dev/urandom, dev/ and run/).
func tst142Build(t *testing.T, kind string) tst142Fixture {
	t.Helper()
	id := hostpathtest.ValidID
	root := hostpathtest.NewRoot(t)
	fx := tst142Fixture{root: root, kind: kind}
	write := func(dir string, names ...string) {
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("tst142 "+name+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	mkdir := func(dir string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	switch kind {
	case "checkpoint":
		fx.family = filepath.Join(root, "checkpoint-artifacts")
		fx.shard = filepath.Join(fx.family, id)
		fx.files = fx.shard
		mkdir(fx.files)
		write(fx.files, "manifest.json", "root.ext4", "data.ext4")
	case "original":
		fx.family = filepath.Join(root, "persistent-disks")
		fx.shard = filepath.Join(fx.family, id)
		fx.files = filepath.Join(fx.shard, "jails", "firecracker", id, "root")
		for _, dir := range []string{fx.files, filepath.Join(fx.files, "dev"), filepath.Join(fx.files, "run")} {
			mkdir(dir)
		}
		write(fx.files, "root.ext4", "data.ext4")
		if err := unix.Mknod(filepath.Join(fx.files, "dev", "urandom"), unix.S_IFCHR|0o600, int(unix.Mkdev(1, 9))); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("kind %q", kind)
	}
	for _, dir := range []string{fx.family, fx.shard} {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

// read walks the fixture's shard the way the cleanup does and returns the
// object names it pinned.
func (fx tst142Fixture) read() ([]string, error) {
	fd, err := unix.Open(fx.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	tree, err := ordinaryCleanupShardTree(context.Background(), fd, ordinaryCleanupShard{Version: 1, Kind: fx.kind, ID: hostpathtest.ValidID}, uint32(os.Getuid()))
	if err != nil {
		if tree != nil {
			tree.Close()
			return nil, errors.New("a refused walk returned a tree")
		}
		return nil, err
	}
	defer tree.Close()
	var names []string
	for _, o := range tree.Inventory() {
		names = append(names, o.Name)
	}
	sort.Strings(names)
	return names, nil
}

type tst142Case struct {
	name, kind string
	plant      func(*testing.T, tst142Fixture)
}

func tst142Swap(t *testing.T, path string, plant func(string) error) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := plant(path); err != nil {
		t.Fatal(err)
	}
}

func tst142Symlink(target string) func(string) error {
	return func(path string) error { return os.Symlink(target, path) }
}

func tst142FIFO(path string) error { return unix.Mkfifo(path, 0o600) }

func TestTST142CleanupShardTreeRefusesEntriesWithoutSnapshot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the shard families must be root-owned")
	}
	id := hostpathtest.ValidID
	want := map[string]string{
		"checkpoint": ". data.ext4 manifest.json root.ext4",
		"original": strings.Join([]string{".", "jails", "jails/firecracker", "jails/firecracker/" + id, "jails/firecracker/" + id + "/root",
			"jails/firecracker/" + id + "/root/data.ext4", "jails/firecracker/" + id + "/root/dev", "jails/firecracker/" + id + "/root/dev/urandom",
			"jails/firecracker/" + id + "/root/root.ext4", "jails/firecracker/" + id + "/root/run"}, " "),
	}
	var cases []tst142Case
	for _, kind := range []string{"checkpoint", "original"} {
		cases = append(cases,
			// The family directory is a symlink to a faithful copy beside it.
			tst142Case{kind + "/family-symlink", kind, func(t *testing.T, fx tst142Fixture) {
				if err := os.Rename(fx.family, fx.family+"-real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(fx.family)+"-real", fx.family); err != nil {
					t.Fatal(err)
				}
			}},
			// The shard directory is a symlink to a valid sibling shard.
			tst142Case{kind + "/shard-symlink", kind, func(t *testing.T, fx tst142Fixture) {
				if err := os.Rename(fx.shard, filepath.Join(fx.family, tst142Sibling)); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tst142Sibling, fx.shard); err != nil {
					t.Fatal(err)
				}
			}},
			// The shard directory is a FIFO.
			tst142Case{kind + "/shard-fifo", kind, func(t *testing.T, fx tst142Fixture) {
				if err := os.RemoveAll(fx.shard); err != nil {
					t.Fatal(err)
				}
				if err := tst142FIFO(fx.shard); err != nil {
					t.Fatal(err)
				}
			}},
			// root.ext4 is a symlink to its regular sibling data.ext4.
			tst142Case{kind + "/file-symlink", kind, func(t *testing.T, fx tst142Fixture) {
				tst142Swap(t, filepath.Join(fx.files, "root.ext4"), tst142Symlink("data.ext4"))
			}},
			// root.ext4 is a FIFO.
			tst142Case{kind + "/file-fifo", kind, func(t *testing.T, fx tst142Fixture) {
				tst142Swap(t, filepath.Join(fx.files, "root.ext4"), tst142FIFO)
			}},
			// root.ext4 has a second name outside the shard.
			tst142Case{kind + "/file-hard-link", kind, func(t *testing.T, fx tst142Fixture) {
				if err := os.Link(filepath.Join(fx.files, "root.ext4"), filepath.Join(fx.root, "tst142-link")); err != nil {
					t.Fatal(err)
				}
			}},
		)
	}
	cases = append(cases,
		// A directory component inside the disk tree (root/dev) is a
		// symlink to its empty sibling directory root/run.
		tst142Case{"original/directory-symlink", "original", func(t *testing.T, fx tst142Fixture) {
			if err := os.RemoveAll(filepath.Join(fx.files, "dev")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("run", filepath.Join(fx.files, "dev")); err != nil {
				t.Fatal(err)
			}
		}},
		// The character device the disk tree allows has a second name.
		tst142Case{"original/device-hard-link", "original", func(t *testing.T, fx tst142Fixture) {
			if err := os.Link(filepath.Join(fx.files, "dev", "urandom"), filepath.Join(fx.root, "tst142-link")); err != nil {
				t.Fatal(err)
			}
		}},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			control := tst142Build(t, c.kind)
			names, err := control.read()
			if err != nil || strings.Join(names, " ") != want[c.kind] {
				t.Fatalf("control: %v %v", names, err)
			}
			fx := tst142Build(t, c.kind)
			c.plant(t, fx)
			names, err = fx.read()
			if err == nil {
				t.Fatalf("read the planted tree: %v", names)
			}
			// The family directory is opened O_DIRECTORY|O_NOFOLLOW, which
			// the kernel refuses on a symlink with ENOTDIR; the shard
			// directory with RESOLVE_NO_SYMLINKS (ELOOP); every entry below
			// it by the walk's own type and link-count checks.
			if !errors.Is(err, ErrRecoveryRequired) && !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
				t.Fatalf("planted tree: %v, want ErrRecoveryRequired, ELOOP or ENOTDIR", err)
			}
			t.Logf("refused: %v", err)
		})
	}
}
