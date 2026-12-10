package serviceinstall

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFreshOwnedModesUnderRestrictiveUmask(t *testing.T) {
	if os.Getenv("SHAPEBOX_SERVICEINSTALL_UMASK_CHILD") == "1" {
		syscall.Umask(0077)
		root := os.Getenv("SHAPEBOX_SERVICEINSTALL_UMASK_DIR")
		for _, entry := range []struct {
			name string
			mode os.FileMode
		}{{"release", 0755}, {"private", 0700}} {
			path := filepath.Join(root, entry.name)
			if e := mkdirOwned(path, entry.mode); e != nil {
				t.Fatal(e)
			}
			st, e := os.Stat(path)
			if e != nil || st.Mode().Perm() != entry.mode {
				t.Fatal("directory mode masked")
			}
			if e = mkdirOwned(path, 0700); e == nil {
				t.Fatal("existing directory adopted")
			}
			st, _ = os.Stat(path)
			if st.Mode().Perm() != entry.mode {
				t.Fatal("existing directory mutated")
			}
		}
		for _, entry := range []struct {
			name string
			mode os.FileMode
		}{{"release/agent", 0555}, {"private/secret", 0600}, {"release/unit", 0644}} {
			path := filepath.Join(root, entry.name)
			if e := exclusive(path, []byte("owned content"), entry.mode); e != nil {
				t.Fatal(e)
			}
			st, e := os.Stat(path)
			if e != nil || st.Mode().Perm() != entry.mode {
				t.Fatal("file mode masked")
			}
			if e = exclusive(path, []byte("replacement"), 0600); e == nil {
				t.Fatal("existing file adopted")
			}
			b, _ := os.ReadFile(path)
			if string(b) != "owned content" {
				t.Fatal("existing file overwritten")
			}
		}
		link := filepath.Join(root, "link")
		if e := os.Symlink(filepath.Join(root, "private"), link); e != nil {
			t.Fatal(e)
		}
		if e := mkdirOwned(link, 0755); e == nil {
			t.Fatal("directory symlink adopted")
		}
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestFreshOwnedModesUnderRestrictiveUmask$", "-test.count=1")
	child.Env = append(os.Environ(), "SHAPEBOX_SERVICEINSTALL_UMASK_CHILD=1", "SHAPEBOX_SERVICEINSTALL_UMASK_DIR="+t.TempDir())
	if b, e := child.CombinedOutput(); e != nil {
		t.Fatalf("isolated umask regression: %v: %s", e, b)
	}
}
