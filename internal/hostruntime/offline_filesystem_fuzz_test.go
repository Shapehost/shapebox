package hostruntime

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"testing"
)

// FuzzOfflineExt4Superblock feeds disk-controlled superblock bytes (the
// guest wrote the filesystem) and a size to the offline ext4 clean-state
// check. With seal set the harness recomputes the CRC32C first, so mutations
// reach the field checks instead of stopping at the checksum. Properties: no
// panic; only ErrOfflineFilesystemUnverified as a refusal; accepted evidence
// is Valid and restates the input exactly (UUID bytes, superblock digest,
// size), and is given only for a sealed, cleanly unmounted, error-free,
// orphan-free superblock whose block count is the size.
func FuzzOfflineExt4Superblock(f *testing.F) {
	good := cleanSuperblockFixture()
	f.Add(good, int64(16<<20), false)
	f.Add(good, int64(16<<20)+512, false)
	dirty := append([]byte(nil), good...)
	dirty[0x3a] = 0
	f.Add(dirty, int64(16<<20), true)
	f.Add(good[:1023], int64(16<<20), false)
	// Sealed superblocks one clean-state condition away from good, so each
	// refusal is in the seed corpus rather than left for the fuzzer to find:
	// state "clean with errors", an orphan list head, an error count, an
	// orphan file inode, and a block count that is not the size.
	for _, field := range []struct {
		offset, size int
		value        uint32
	}{{0x3a, 2, 3}, {0xe8, 4, 1}, {0x194, 4, 1}, {0x280, 4, 1}, {4, 4, 4095}} {
		b := append([]byte(nil), good...)
		if field.size == 2 {
			binary.LittleEndian.PutUint16(b[field.offset:], uint16(field.value))
		} else {
			binary.LittleEndian.PutUint32(b[field.offset:], field.value)
		}
		f.Add(b, int64(16<<20), true)
	}
	f.Fuzz(func(t *testing.T, raw []byte, size int64, seal bool) {
		b := append([]byte(nil), raw...)
		if seal && len(b) == 1024 {
			sealSuperblockFixture(b)
		}
		e, err := offlineExt4Superblock(b, size)
		if err != nil {
			if !errors.Is(err, ErrOfflineFilesystemUnverified) || e != (FilesystemCleanEvidence{}) {
				t.Fatalf("refusal %v with evidence %+v", err, e)
			}
			return
		}
		u16 := func(o int) uint16 { return binary.LittleEndian.Uint16(b[o:]) }
		u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
		digest := sha256.Sum256(b)
		blocks := uint64(u32(4)) | uint64(u32(0x150))<<32
		switch {
		case !e.Valid(), len(b) != 1024:
			t.Fatalf("invalid evidence %+v", e)
		case e.UUID != hex.EncodeToString(b[0x68:0x78]) || e.SuperblockSHA256 != hex.EncodeToString(digest[:]) || e.FilesystemBytes != size:
			t.Fatalf("evidence does not restate its input: %+v", e)
		case ^crc32.Checksum(b[:0x3fc], crc32.MakeTable(crc32.Castagnoli)) != u32(0x3fc):
			t.Fatal("accepted a superblock with a bad checksum")
		case u16(0x38) != 0xef53 || u16(0x3a) != 1:
			t.Fatal("accepted a superblock that is not a cleanly unmounted ext4")
		case u32(0x194) != 0 || u32(0xe8) != 0 || u32(0x280) != 0:
			t.Fatal("accepted a superblock with errors or orphans")
		case size%4096 != 0 || blocks != uint64(size/4096):
			t.Fatalf("accepted %d blocks for %d bytes", blocks, size)
		}
	})
}
