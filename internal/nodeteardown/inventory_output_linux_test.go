package nodeteardown

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Exercise filesystem checks independently of a planner review.
func pinInventoryOutputDirectories(ctx context.Context, root *fsys, path, data, workspace string, recovery []serviceinstall.InstallRecord, heldData *os.File) (*inventoryOutputParent, error) {
	return (&inventoryOutputParent{path: path, data: data, workspace: workspace, recovery: recovery, heldData: heldData}).pin(ctx, root)
}

func TestInventoryOutputName(t *testing.T) {
	const data, ws = "/data", "/workspace"
	for _, path := range []string{"/exports/request", "/data-archive/request", "/workspace.old/request", "/etc/systemd-extra/review"} {
		if !inventoryOutputName(path, data, ws) {
			t.Fatalf("refused independent path %q", path)
		}
	}
	bad := []string{"", "/", "relative", "/out/", "/out//file", "/out/./file", "/out/../file", "/out/\x00", "/out/\xff", "/" + strings.Repeat("x", unix.NAME_MAX+1), strings.Repeat("/x", unix.PathMax/2)}
	for _, name := range bad {
		if inventoryOutputName(name, data, ws) || inventoryOutputName("/exports/request", name, ws) || inventoryOutputName("/exports/request", data, name) {
			t.Fatalf("unsafe name accepted %q", name)
		}
	}
	for _, root := range []string{data, ws, "/etc/shapebox-services", "/opt/shapebox-services", "/etc/systemd", "/var/lib/shapebox-node", "/run/shapebox-helper"} {
		if inventoryOutputName(root, data, ws) || inventoryOutputName(root+"/child/request", data, ws) {
			t.Fatalf("permitted output in %q", root)
		}
	}
}

func TestInventoryOutputParent(t *testing.T) {
	requireRoot(t)
	const path = "/trusted/out/request"
	for _, tc := range []string{"stable", "no deadline", "expired", "missing", "symlink", "unsafe root", "unsafe ancestor", "unsafe parent", "service owned", "existing", "directory", "dangling", "fifo", "replace parent", "replace ancestor", "chmod", "new entry", "mount", "missing data", "missing workspace", "linked exclusion", "changed workspace", "new exclusion", "changed missing parent", "new intermediate", "cancel", "close"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.MkdirTemp("/dev/shm", "inventory-output-")
			must(err)
			t.Cleanup(func() { must(os.RemoveAll(root)) })
			parent := root + "/trusted/out"
			must(os.MkdirAll(parent, 0700))
			must(os.MkdirAll(root+"/data/workspace", 0700))
			fs, err := openFS(root, 0)
			must(err)
			defer fs.close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			refuse := true
			switch tc {
			case "no deadline":
				ctx = context.Background()
			case "expired":
				cancel()
			case "changed missing parent":
				must(os.Mkdir(root+"/opt", 0755))
				refuse = false
			case "new intermediate":
				must(os.Mkdir(root+"/var", 0755))
				refuse = false
			case "missing data":
				must(os.RemoveAll(root + "/data"))
			case "missing workspace":
				must(os.Remove(root + "/data/workspace"))
			case "linked exclusion":
				must(os.Symlink("trusted", root+"/opt"))
			case "missing":
				must(os.Remove(parent))
			case "symlink":
				must(os.Rename(root+"/trusted", root+"/real"))
				must(os.Symlink("real", root+"/trusted"))
			case "unsafe root":
				must(os.Chmod(root, 0777))
			case "unsafe ancestor":
				must(os.Chmod(root+"/trusted", 0720))
			case "unsafe parent":
				must(os.Chmod(parent, 0702))
			case "service owned":
				fs.owned = map[string]uint32{"/trusted/out": 61002}
				must(os.Chown(parent, 61002, 61002))
			case "existing":
				must(os.WriteFile(root+path, []byte("existing"), 0600))
			case "directory":
				must(os.Mkdir(root+path, 0700))
			case "dangling":
				must(os.Symlink("absent", root+path))
			case "fifo":
				must(unix.Mkfifo(root+path, 0600))
			default:
				refuse = false
			}
			pin, err := pinInventoryOutputDirectories(ctx, fs, path, "/data", "/data/workspace", nil, nil)
			if refuse {
				if pin != nil || err != errInventoryPreview {
					t.Fatalf("expected refusal, got %v %v", pin, err)
				}
				if tc == "existing" {
					b, err := os.ReadFile(root + path)
					must(err)
					if string(b) != "existing" {
						t.Fatal("existing file changed")
					}
				}
				return
			}
			must(err)
			defer pin.close()
			if !pin.matches(ctx) {
				t.Fatal("stable pin refused")
			}
			entries, err := os.ReadDir(parent)
			must(err)
			if len(entries) != 0 {
				t.Fatal("validation emitted an entry")
			}
			switch tc {
			case "stable":
				return
			case "replace parent":
				must(os.Rename(parent, parent+".old"))
				must(os.Mkdir(parent, 0700))
			case "replace ancestor":
				must(os.Rename(root+"/trusted", root+"/old"))
				must(os.Mkdir(root+"/trusted", 0700))
				must(os.Rename(root+"/old/out", parent))
			case "chmod":
				must(os.Chmod(parent, 0777))
			case "new entry":
				must(os.Symlink("absent", root+path))
			case "changed workspace":
				must(os.Rename(root+"/data/workspace", root+"/data/old"))
				must(os.Mkdir(root+"/data/workspace", 0700))
			case "changed missing parent":
				must(os.Rename(root+"/opt", root+"/old-opt"))
				must(os.Mkdir(root+"/opt", 0755))
			case "new intermediate":
				must(os.Mkdir(root+"/var/lib", 0755))
			case "new exclusion":
				must(os.MkdirAll(root+"/etc/systemd", 0755))
			case "mount":
				pin.mount++
			case "cancel":
				cancel()
			case "close":
				pin.close()
			}
			if pin.matches(ctx) {
				t.Fatal("stale pin accepted")
			}
		})
	}
}

// Model a bind of /srv/source at /data without mount privileges. The
// independently opened /data descriptor and the middle output ancestor
// would have the same device and inode despite their unrelated prefixes.
func TestInventoryOutputAlias(t *testing.T) {
	root := t.TempDir()
	source := root + "/srv/source"
	if err := os.MkdirAll(source+"/runtime/subdir", 0700); err != nil {
		t.Fatal(err)
	}
	open := func(path string) int {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return int(f.Fd())
	}
	ancestors := []int{open(root), open(root + "/srv"), open(source), open(source + "/runtime"), open(source + "/runtime/subdir")}
	for _, path := range []string{source, source + "/runtime", source + "/runtime/subdir"} {
		if inventoryOutputSeparate(open(path), ancestors, []string{"/data"}) {
			t.Fatalf("accepted alias of %s", path)
		}
	}
	// A missing optional root has no inode of its own. Model a bind of
	// its parent by opening the same inode through independent descriptors.
	protected := open(source)
	if missingOutputSeparate(protected, open(source)) || !missingOutputSeparate(protected, open(source+"/runtime")) ||
		missingOutputSeparate(-1, open(source)) || missingOutputSeparate(protected, -1) {
		t.Fatal("wrong missing-tree parent comparison")
	}
	if !inventoryOutputSeparate(protected, ancestors[:2], []string{source, source + ".backup/nested"}) {
		t.Fatal("independent output refused")
	}
	if inventoryOutputSeparate(protected, ancestors[:2], []string{source + "/nested"}) {
		t.Fatal("nested mount accepted")
	}
}

func TestInventoryOutputAbsentRoot(t *testing.T) {
	requireRoot(t)
	root, err := os.MkdirTemp("/dev/shm", "inventory-output-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	for _, dir := range []string{"/opt/review", "/var", "/data/workspace"} {
		if err := os.MkdirAll(root+dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := openFS(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, name := range []string{"/opt/SHAPEBOX-SERVICES", "/opt/other", "/var/lib", "/etc"} {
		if !inventoryOutputName(name, "/data", "/data/workspace") {
			t.Fatal("expected to reach descriptor checks", name)
		}
		pin, err := pinInventoryOutputDirectories(ctx, fs, name, "/data", "/data/workspace", nil, nil)
		if pin != nil || err != errInventoryPreview {
			t.Fatal("accepted possible alias of missing component", name, err)
		}
		if _, err := os.Lstat(root + name); !os.IsNotExist(err) {
			t.Fatal("created output", name, err)
		}
	}
	// A separate existing subdirectory of /opt remains eligible.
	pin, err := pinInventoryOutputDirectories(ctx, fs, "/opt/review/request", "/data", "/data/workspace", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	if !pin.matches(ctx) {
		t.Fatal("independent directory refused")
	}
}
