package hostruntime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// writeFixturePublicationProvenance writes the publication provenance record
// that checkpoint.Store.Publish leaves beside a published checkpoint, for a
// fixture that builds "<store>/<id>/" by hand. Since CKP-110 (owner decision
// 2026-12-04) every strict store path refuses a checkpoint without a record,
// so a fixture modelling a checkpoint the store published must carry one. Call
// it once the five objects have their final bytes, modes and owners. The
// record is checked with checkpoint.ValidatePublicationSnapshot, so a change
// to the record format fails here instead of in the test that uses it. It is
// the record checkpoint.publishProvenance writes inside Store.Publish: the
// canonical record of the published directory and its five objects,
// newline-terminated, mode 0600.
func writeFixturePublicationProvenance(t *testing.T, store string, m checkpoint.Manifest) {
	t.Helper()
	stat := func(path string) checkpoint.PublicationObject {
		t.Helper()
		var st unix.Stat_t
		if e := unix.Lstat(path, &st); e != nil {
			t.Fatal(e)
		}
		return checkpoint.PublicationObject{Device: uint64(st.Dev), Inode: uint64(st.Ino), Bytes: int64(st.Size), Mode: uint32(st.Mode), UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink)}
	}
	dir := filepath.Join(store, m.CheckpointID)
	record := struct {
		Version   int                             `json:"version"`
		Manifest  checkpoint.Manifest             `json:"manifest"`
		Directory checkpoint.PublicationObject    `json:"directory"`
		Files     [5]checkpoint.PublicationObject `json:"files"`
	}{Version: 1, Manifest: m.Canonical(), Directory: stat(dir)}
	for i, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName, "manifest.json"} {
		record.Files[i] = stat(filepath.Join(dir, name))
	}
	raw, e := json.Marshal(record)
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if e = checkpoint.ValidatePublicationSnapshot(raw, m, record.Directory, record.Files); e != nil {
		t.Fatal("fixture publication provenance does not validate", e)
	}
	path := filepath.Join(store, m.CheckpointID+".provenance.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// Exactly 0600 whatever the umask, as Publish leaves it.
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
}
