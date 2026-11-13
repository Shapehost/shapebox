package hostruntime

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"os"
	"strings"
)

var ErrOfflineFilesystemUnverified = errors.New("offline ext4 clean state unavailable")

// FilesystemCleanEvidence records only the bounded primary-superblock check.
// It is neither a full filesystem check nor application transaction evidence.
// The caller must separately prove the exact disk owner, absence of writers,
// graceful shutdown and host fsync before using this as snapshot evidence.
type FilesystemCleanEvidence struct {
	Version          int    `json:"version"`
	Scope            string `json:"scope"`
	UUID             string `json:"uuid"`
	FilesystemBytes  int64  `json:"filesystem_bytes"`
	BlockSize        uint32 `json:"block_size"`
	SuperblockSHA256 string `json:"superblock_sha256"`
	CleanlyUnmounted bool   `json:"cleanly_unmounted"`
	ChecksumVerified bool   `json:"checksum_verified"`
	OrphansAbsent    bool   `json:"orphans_absent"`
	ErrorsAbsent     bool   `json:"errors_absent"`
}

func (e FilesystemCleanEvidence) Valid() bool {
	return e.Version == 1 && e.Scope == "ext4_superblock_clean_v1" &&
		operationPattern.MatchString(e.UUID) && e.UUID != strings.Repeat("0", 32) &&
		e.FilesystemBytes >= 32768 && e.FilesystemBytes%4096 == 0 && e.BlockSize == 4096 &&
		digestPattern.MatchString(e.SuperblockSHA256) && e.CleanlyUnmounted &&
		e.ChecksumVerified && e.OrphansAbsent && e.ErrorsAbsent
}

func verifyOfflineExt4(file *os.File) (FilesystemCleanEvidence, error) {
	if file == nil {
		return FilesystemCleanEvidence{}, ErrOfflineFilesystemUnverified
	}
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return FilesystemCleanEvidence{}, ErrOfflineFilesystemUnverified
	}
	var block [1024]byte
	if n, err := file.ReadAt(block[:], 1024); err != nil || n != len(block) {
		return FilesystemCleanEvidence{}, ErrOfflineFilesystemUnverified
	}
	return offlineExt4Superblock(block[:], st.Size())
}

// Offsets and CRC are defined in Linux Documentation/filesystems/ext4/super.rst
// and fs/ext4/super.c:ext4_superblock_csum. No filesystem is mounted or repaired.
// Feature support is intentionally the qualified Ubuntu image's exact tuple;
// unknown layouts must not acquire clean-state evidence by optimistic parsing.
func offlineExt4Superblock(b []byte, size int64) (FilesystemCleanEvidence, error) {
	var zero FilesystemCleanEvidence
	if len(b) != 1024 || size < 32768 {
		return zero, ErrOfflineFilesystemUnverified
	}
	u16 := func(offset int) uint16 { return binary.LittleEndian.Uint16(b[offset:]) }
	u32 := func(offset int) uint32 { return binary.LittleEndian.Uint32(b[offset:]) }
	if u16(0x38) != 0xef53 || u16(0x3a) != 1 || u32(0x4c) != 1 ||
		u32(0x48) != 0 || u32(0x18) != 2 || u32(0x1c) != 2 ||
		u32(0x14) != 0 || u16(0x58) != 256 || u16(0x5a) != 0 || u16(0xfe) != 64 ||
		u32(0x5c) != 0x3c || u32(0x60) != 0x2c2 || u32(0x64) != 0x46b ||
		b[0x175] != 1 || u32(0xe0) == 0 || u32(0xe4) != 0 || u32(0xe8) != 0 ||
		u32(0x194) != 0 || u32(0x280) != 0 || u32(0) == 0 {
		return zero, ErrOfflineFilesystemUnverified
	}
	blocks := uint64(u32(4)) | uint64(u32(0x150))<<32
	if blocks == 0 || size%4096 != 0 || blocks != uint64(size/4096) {
		return zero, ErrOfflineFilesystemUnverified
	}
	// Linux CRC32C starts at all ones and does not complement the final state.
	if ^crc32.Checksum(b[:0x3fc], crc32.MakeTable(crc32.Castagnoli)) != u32(0x3fc) {
		return zero, ErrOfflineFilesystemUnverified
	}
	hash := sha256.Sum256(b)
	e := FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: hex.EncodeToString(b[0x68:0x78]), FilesystemBytes: size, BlockSize: 4096, SuperblockSHA256: hex.EncodeToString(hash[:]), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
	if !e.Valid() {
		return zero, ErrOfflineFilesystemUnverified
	}
	return e, nil
}
