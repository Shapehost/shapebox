//go:build linux

package hostruntime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A real formatter checks the parser and CRC convention independently of the
// synthetic fixtures. This creates only a temporary regular file, never mounts.
func TestOfflineExt4RealFormattedImage(t *testing.T) {
	tool, err := exec.LookPath("mke2fs")
	if err != nil {
		t.Skip("mke2fs unavailable")
	}
	path := filepath.Join(t.TempDir(), "formatted.ext4")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(32 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	features := "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum"
	cmd := exec.CommandContext(ctx, tool, "-q", "-t", "ext4", "-F", "-b", "4096", "-I", "256", "-m", "0", "-O", features, "-E", "lazy_itable_init=0,lazy_journal_init=0", path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("formatter: %v %s", err, output)
	}
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e, err := verifyOfflineExt4(f)
	if err != nil || !e.Valid() {
		t.Fatal("real clean ext4 evidence", e, err)
	}
}
