//go:build linux

package m3teardown

import (
	"os"
	"path/filepath"
	"testing"
)

// TestExportAppliedArchiveForPurge runs only when M3PURGE_EXPORT names a
// directory (internal/m3purge's end-to-end test). It applies the standard
// fixture teardown (revoked, drop) for the installation of this pass and
// renames the whole fixture root, inodes intact, to
// $M3PURGE_EXPORT/<installation>, so that the purge reads a teardown state
// and anchors written by this package's own code.
func TestExportAppliedArchiveForPurge(t *testing.T) {
	dir := os.Getenv("M3PURGE_EXPORT")
	if dir == "" {
		t.Skip("M3PURGE_EXPORT not set")
	}
	f := newFixture(t)
	sha := f.mustPlan(RevocationRevoked, DatabaseDrop)
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseDrop)
	dst := filepath.Join(dir, selected.Name)
	if err = os.Rename(f.env.Root, dst); err != nil {
		t.Fatalf("export (same filesystem required): %v", err)
	}
	if err = os.WriteFile(filepath.Join(dir, selected.Name+".manifest-sha256"), []byte(sha+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
