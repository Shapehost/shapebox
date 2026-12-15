//go:build linux

package hostruntime

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Run only inside a disposable offline VM with a private root-owned XFS parent.
func TestSmokeBootXFS(t *testing.T) {
	parent := os.Getenv("SHAPEBOX_SMOKE_XFS_PARENT")
	if parent == "" {
		t.Skip("requires disposable XFS fixture")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(trusted(parent, true))
	info, err := os.Lstat(parent)
	check(err)
	var fs unix.Statfs_t
	check(unix.Statfs(parent, &fs))
	if os.Geteuid() != 0 || info.Mode() != os.ModeDir|0700 || fs.Type != unix.XFS_SUPER_MAGIC {
		t.Fatal("requires root and private 0700 XFS parent")
	}
	work, err := os.MkdirTemp(parent, ".smoke-")
	check(err)
	t.Cleanup(func() { check(os.RemoveAll(work)) })
	image := func(name string) Artifact {
		t.Helper()
		path := filepath.Join(work, name)
		data := bytes.Repeat([]byte{name[0]}, 8192)
		check(os.WriteFile(path, data, 0600))
		return Artifact{Path: path, SHA256: generationDigest(data)}
	}
	initrd := image("initrd")
	p := Profile{UID: 65534, GID: 65534, Kernel: image("kernel"), RootFS: image("root"), DataDisk: image("data"), Initrd: &initrd}
	for _, name := range []string{"root", "data", "writable"} {
		t.Run(name, func(t *testing.T) {
			jail := filepath.Join(work, "jail-"+name)
			if err := os.Mkdir(jail, 0700); err != nil {
				t.Fatal(err)
			}
			candidate := p
			switch name {
			case "root":
				candidate.RootFS.SHA256 = p.DataDisk.SHA256
			case "data":
				candidate.DataDisk.SHA256 = p.RootFS.SHA256
			}
			err := stageSmokeBoot(t.Context(), candidate, jail, unix.IoctlFileClone)
			if name != "writable" {
				if err == nil || err.Error() != "artifact digest mismatch" {
					t.Fatalf("wrong refusal: %v", err)
				}
				if _, err := os.Lstat(filepath.Join(jail, "initrd")); !os.IsNotExist(err) {
					t.Fatal("unexpected initrd", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for file, src := range map[string]Artifact{"root.ext4": p.RootFS, "data.ext4": p.DataDisk, "vmlinux": p.Kernel, "initrd": initrd} {
				path := filepath.Join(jail, file)
				var st unix.Stat_t
				if err := unix.Lstat(path, &st); err != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != p.UID || st.Gid != p.GID || st.Nlink != 1 {
					t.Fatalf("bad metadata for %s: %+v %v", file, st, err)
				}
				want, err := os.ReadFile(path)
				if err != nil || generationDigest(want) != src.SHA256 {
					t.Fatalf("bad staged %s: %v", file, err)
				}
				if src != p.RootFS && src != p.DataDisk {
					continue
				}
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteAt([]byte{1, 2}, 4095)
				closeErr := f.Close()
				if err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
				want[4095], want[4096] = 1, 2
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("bad reopened %s: %v", file, err)
				}
			}
		})
		for _, src := range []Artifact{p.RootFS, p.DataDisk} {
			data, err := os.ReadFile(src.Path)
			check(err)
			if generationDigest(data) != src.SHA256 {
				t.Fatal("source changed", src.Path)
			}
		}
	}
}
