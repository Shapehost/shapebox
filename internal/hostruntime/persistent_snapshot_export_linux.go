//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"io"
	"path/filepath"
)

func exportBytesHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func readExportChunk(ctx context.Context, workspace string, c ExportCommand, role string, offset, length int64) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	dir := filepath.Join(workspace, "paired-snapshots")
	raw, e := readJournalMode(filepath.Join(dir, c.SnapshotID, "seals.json"), true)
	var pair snapshotPairSeal
	if e != nil || decode(raw, &pair) != nil || pair.ManifestSHA256 != c.SnapshotManifestSHA256 {
		return nil, ErrRecoveryRequired
	}
	var pinned exportSeal
	raw, e = readJournalMode(filepath.Join(workspace, "snapshot-exports", c.PublicationID+".seal.json"), true)
	if e != nil || decode(raw, &pinned) != nil || pinned.CommandSHA256 != c.SHA256() || pinned.Root != pair.Root || pinned.Data != pair.Data {
		return nil, ErrRecoveryRequired
	}
	want := pair.Root
	spec := c.Source.Root
	if role == "data" {
		want = pair.Data
		spec = c.Source.Data
	}
	if want.Bytes != spec.Bytes || want.SHA256 != spec.SHA256 {
		return nil, ErrRecoveryRequired
	}
	fd, e := snapshotOpenDir(dir, c.SnapshotID)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fd)
	f, seal, e := snapshotDisk(fd, role+".ext4")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if seal.Bytes != want.Bytes || seal.Device != want.Device || seal.Inode != want.Inode {
		return nil, ErrRecoveryRequired
	}
	_, before, e := ownershipObjectFD(int(f.Fd()))
	if e != nil {
		return nil, e
	}
	b := make([]byte, int(length))
	n, e := f.ReadAt(b, offset)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if int64(n) != length {
		return nil, ErrRecoveryRequired
	}
	_, after, e := ownershipObjectFD(int(f.Fd()))
	if e != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid || before.Nlink != after.Nlink || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return nil, ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return b, nil
}

func saveExportSeal(workspace string, c ExportCommand) error {
	raw, e := readJournalMode(filepath.Join(workspace, "paired-snapshots", c.SnapshotID, "seals.json"), true)
	var p snapshotPairSeal
	if e != nil || decode(raw, &p) != nil || p.ManifestSHA256 != c.SnapshotManifestSHA256 || p.Root.Inode == 0 || p.Data.Inode == 0 || p.Root.Bytes != c.Source.Root.Bytes || p.Root.SHA256 != c.Source.Root.SHA256 || p.Data.Bytes != c.Source.Data.Bytes || p.Data.SHA256 != c.Source.Data.SHA256 {
		return ErrRecoveryRequired
	}
	return snapshotWrite(filepath.Join(workspace, "snapshot-exports"), c.PublicationID+".seal.json", exportSeal{c.SHA256(), p.Root, p.Data})
}
