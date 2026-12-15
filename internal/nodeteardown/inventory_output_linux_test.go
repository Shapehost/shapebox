package nodeteardown

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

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
	for _, tc := range []string{"stable", "no deadline", "expired", "missing", "symlink", "unsafe root", "unsafe ancestor", "unsafe parent", "service owned", "existing", "directory", "dangling", "fifo", "replace parent", "replace ancestor", "chmod", "new entry", "mount", "directory identity", "cancel", "close"} {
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
			pin, err := pinInventoryOutputParent(ctx, fs, path, "/data", "/data/workspace")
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
			case "directory identity":
				// Exercise the identity checks independently of the lexical filter.
				pin.forbidden = []string{"/trusted/out"}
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
