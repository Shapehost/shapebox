package nodeteardown

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func TestServiceIdentityPin(t *testing.T) {
	requireRoot(t)
	for _, change := range []string{"unchanged", "closed", "cancelled", "no deadline", "wrong mount", "wrong DATA", "wrong state", "wrong ancestor", "replace DATA", "replace state", "replace file", "truncate", "same length", "directory mode", "directory owner", "file mode", "file owner", "file group", "hard link", "symbolic link", "fifo", "oversized"} {
		t.Run(change, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			root := t.TempDir()
			data := root + "/data"
			state := data + "/service-agent"
			path := state + "/identity.json"
			must(os.MkdirAll(state, 0700))
			uid, gid := int(serviceinstall.UID), int(serviceinstall.GID)
			must(os.Chown(state, uid, gid))
			raw := []byte(`{"node_id":"fixture"}`)
			write := func() { must(os.WriteFile(path, raw, 0600)); must(os.Chown(path, uid, gid)) }
			write()
			fs, err := openFS(root, 0)
			must(err)
			defer fs.close()
			var st unix.Stat_t
			must(unix.Stat(data, &st))
			id, err := statxMountID(fs.root, "data")
			must(err)
			h := Host{DataDir: "/data", DataDevice: uint64(st.Dev), DataInode: st.Ino, MountID: strconv.FormatUint(id, 10)}
			layout := serviceinstall.TeardownLayout{DataDir: h.DataDir, State: h.DataDir + "/service-agent"}
			switch change {
			case "wrong mount":
				h.MountID = "0"
			case "wrong DATA":
				h.DataInode++
			case "wrong state":
				layout.State = "/data"
			case "wrong ancestor":
				must(os.Chmod(root, 0777))
			case "no deadline":
				ctx = context.Background()
			case "symbolic link":
				must(os.Rename(path, path+".old"))
				must(os.Symlink(path+".old", path))
			case "fifo":
				must(os.Remove(path))
				must(unix.Mkfifo(path, 0600))
			case "oversized":
				must(os.Truncate(path, maxIdentity+1))
			}
			p, err := pinServiceIdentity(ctx, fs, layout, h)
			switch change {
			case "wrong mount", "wrong DATA", "wrong state", "wrong ancestor", "no deadline", "symbolic link", "fifo", "oversized":
				if err != errInventoryPreview || p != nil {
					t.Fatal("unexpected pin")
				}
				return
			}
			must(err)
			defer p.close()
			for range 2 {
				b, err := p.contents(ctx)
				must(err)
				equal := bytes.Equal(b, raw)
				clear(b)
				if !equal {
					t.Fatal("unexpected identity content")
				}
			}
			switch change {
			case "unchanged":
				return
			case "closed":
				p.close()
			case "cancelled":
				cancel()
			case "replace DATA":
				must(os.Rename(data, data+".old"))
				must(os.Mkdir(data, 0700))
				must(os.Rename(data+".old/service-agent", state))
			case "replace state":
				must(os.Rename(state, state+".old"))
				must(os.Mkdir(state, 0700))
				must(os.Chown(state, uid, gid))
				must(os.Rename(state+".old/identity.json", path))
			case "replace file":
				must(os.Rename(path, path+".old"))
				write()
			case "truncate":
				must(os.Truncate(path, 0))
			case "same length":
				must(os.WriteFile(path, bytes.Repeat([]byte{'a'}, len(raw)), 0600))
				must(os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)))
			case "directory mode":
				must(os.Chmod(state, 0755))
			case "directory owner":
				must(os.Chown(state, 0, 0))
			case "file mode":
				must(os.Chmod(path, 0644))
			case "file owner":
				must(os.Chown(path, 0, gid))
			case "file group":
				must(os.Chown(path, uid, 0))
			case "hard link":
				must(os.Link(path, path+".link"))
			}
			if p.matches(ctx) {
				t.Fatal("accepted changed identity")
			}
			if b, err := p.contents(ctx); err != errInventoryPreview || b != nil {
				clear(b)
				t.Fatal("disclosed changed identity")
			}
		})
	}
}
