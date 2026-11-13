package hostruntime

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func cleanSuperblockFixture() []byte {
	b := make([]byte, 1024)
	for offset, value := range map[int]uint32{0: 1024, 4: 4096, 0x18: 2, 0x1c: 2, 0x4c: 1, 0x5c: 0x3c, 0x60: 0x2c2, 0x64: 0x46b, 0xe0: 8} {
		binary.LittleEndian.PutUint32(b[offset:], value)
	}
	for offset, value := range map[int]uint16{0x38: 0xef53, 0x3a: 1, 0x58: 256, 0xfe: 64} {
		binary.LittleEndian.PutUint16(b[offset:], value)
	}
	b[0x68] = 1
	b[0x175] = 1
	sealSuperblockFixture(b)
	return b
}
func sealSuperblockFixture(b []byte) {
	binary.LittleEndian.PutUint32(b[0x3fc:], ^crc32.Checksum(b[:0x3fc], crc32.MakeTable(crc32.Castagnoli)))
}
func TestOfflineExt4RejectsDirtyUnknownOrCorruptSuperblocks(t *testing.T) {
	good := cleanSuperblockFixture()
	e, err := offlineExt4Superblock(good, 16<<20)
	if err != nil || !e.Valid() {
		t.Fatal("clean metadata rejected", e, err)
	}
	for name, mutate := range map[string]func([]byte){
		"dirty":               func(b []byte) { b[0x3a] = 0 },
		"error_state":         func(b []byte) { b[0x3a] = 3 },
		"recovery_required":   func(b []byte) { b[0x60] |= 4 },
		"orphan_list":         func(b []byte) { b[0xe8] = 1 },
		"orphan_file":         func(b []byte) { b[0x280] = 1 },
		"error_history":       func(b []byte) { b[0x194] = 1 },
		"unknown_feature":     func(b []byte) { b[0x67] = 0x80 },
		"external_journal":    func(b []byte) { b[0xe4] = 1 },
		"wrong_geometry":      func(b []byte) { b[4]++ },
		"missing_uuid":        func(b []byte) { b[0x68] = 0 },
		"wrong_checksum_type": func(b []byte) { b[0x175] = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			b := append([]byte(nil), good...)
			mutate(b)
			sealSuperblockFixture(b)
			if _, err := offlineExt4Superblock(b, 16<<20); !errors.Is(err, ErrOfflineFilesystemUnverified) {
				t.Fatal("unsafe metadata accepted", err)
			}
		})
	}
	bad := append([]byte(nil), good...)
	bad[0x80] ^= 1
	if _, err := offlineExt4Superblock(bad, 16<<20); err == nil {
		t.Fatal("checksum corruption accepted")
	}
	if _, err := offlineExt4Superblock(good[:1000], 16<<20); err == nil {
		t.Fatal("short superblock accepted")
	}
}
func TestOfflineExt4ReadOnlyBoundedFileInspection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(16 << 20); err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt(cleanSuperblockFixture(), 1024); err != nil {
		t.Fatal(err)
	}
	f.Close()
	f, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, _ := f.Stat()
	if e, err := verifyOfflineExt4(f); err != nil || !e.Valid() {
		t.Fatal(e, err)
	}
	after, _ := f.Stat()
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("inspection changed disk")
	}
	if _, err := verifyOfflineExt4(nil); err == nil {
		t.Fatal("nil disk accepted")
	}
}
