package main

import (
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/scripts/lab/m1review"
	"golang.org/x/sys/unix"
)

func TestReadMarker(t *testing.T) {
	node := strings.Repeat("a", 32)
	sum := strings.Repeat("b", 64)
	raw := `{"version":1,"node_id":"` + node + `","certificate_sha256":"` + sum + `","path":"/v1/nodes/heartbeat","observed_at":"2026-12-14T09:10:11.123456Z"}`
	for _, fault := range []string{"", "wrong data inode", "wrong device", "wrong data owner", "wrong owner", "wrong group", "wrong state", "wrong node", "data mode", "state mode", "file mode", "state link", "file link", "hard link", "fifo", "absent", "empty", "oversize", "alias", "duplicate", "trailing", "unknown", "bad timestamp", "bad digest", "version"} {
		t.Run(fault, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			data := t.TempDir()
			state := data + "/service-agent"
			path := state + "/revoked.json"
			must(os.Chmod(data, 0700))
			must(os.Mkdir(state, 0700))
			var root, dir, file unix.Stat_t
			must(unix.Lstat(data, &root))
			must(unix.Lstat(state, &dir))
			target := m1review.Target{HostState: state, NodeID: node, DataDevice: uint64(root.Dev), DataInode: root.Ino}
			rootUID, uid, gid := root.Uid, dir.Uid, dir.Gid
			body := raw
			switch fault {
			case "wrong data inode":
				target.DataInode++
			case "wrong device":
				target.DataDevice++
			case "wrong data owner":
				rootUID++
			case "wrong owner":
				uid++
			case "wrong group":
				gid++
			case "wrong state":
				target.HostState += "-other"
			case "wrong node":
				target.NodeID = strings.Repeat("c", 32)
			case "data mode":
				must(os.Chmod(data, 0755))
			case "state mode":
				must(os.Chmod(state, 0755))
			case "empty":
				body = ""
			case "oversize":
				body += strings.Repeat(" ", 16385-len(body))
			case "alias":
				body = strings.Replace(body, "node_id", "NODE_ID", 1)
			case "duplicate":
				body = strings.Replace(body, "{", `{"node_id":"`+node+`",`, 1)
			case "trailing":
				body += "{}"
			case "unknown":
				body = strings.Replace(body, "{", `{"extra":"private",`, 1)
			case "bad timestamp":
				body = strings.Replace(body, "2026-", "not-", 1)
			case "bad digest":
				body = strings.Replace(body, sum, "", 1)
			case "version":
				body = strings.Replace(body, `"version":1`, `"version":2`, 1)
			}
			must(os.WriteFile(path, []byte(body), 0600))
			must(unix.Lstat(path, &file))
			switch fault {
			case "absent":
				must(os.Remove(path))
			case "fifo":
				must(os.Remove(path))
				must(unix.Mkfifo(path, 0600))
			case "file mode":
				must(os.Chmod(path, 0644))
			case "file link":
				must(os.Rename(path, path+".other"))
				must(os.Symlink(path+".other", path))
			case "hard link":
				must(os.Link(path, path+".other"))
			case "state link":
				must(os.Rename(state, state+".other"))
				must(os.Symlink(state+".other", state))
			}
			got, err := markerForOwners(data, target, rootUID, uid, gid)
			if fault != "" {
				if err != refused || got != (m1review.Marker{}) {
					t.Fatal("did not return an empty refusal")
				}
				return
			}
			want := m1review.Marker{Path: path, NodeID: node, Regular: true, UID: uid, GID: gid, Mode: 0600, Device: uint64(file.Dev), Inode: file.Ino}
			if err != nil || got != want {
				t.Fatal("unexpected marker metadata")
			}
			if _, err := readMarker(data, target); err != refused {
				t.Fatal("accepted fixture owners as installed service")
			}
		})
	}
}

func TestMarkerChanged(t *testing.T) {
	var first unix.Stat_t
	for _, change := range []func(*unix.Stat_t){
		func(st *unix.Stat_t) { st.Ino++ },
		func(st *unix.Stat_t) { st.Ctim.Sec++ },
		func(st *unix.Stat_t) { st.Mtim.Sec++ },
		func(st *unix.Stat_t) { st.Nlink++ },
	} {
		next := first
		change(&next)
		if sameMarker(first, next) {
			t.Fatal("ignored changed identity or contents")
		}
	}
}
