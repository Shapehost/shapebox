// Package runtimeprofile defines immutable portable resource identities, not host paths.
package runtimeprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type Shape struct {
	Version     int   `json:"version"`
	VCPUs       int64 `json:"vcpus"`
	MemoryMiB   int64 `json:"memory_mib"`
	OverheadMiB int64 `json:"overhead_mib"`
	DiskMiB     int64 `json:"disk_mib"`
	SnapshotMiB int64 `json:"snapshot_mib"`
	PidsMax     int64 `json:"pids_max"`
}

func Legacy() Shape { return Shape{1, 1, 256, 512, 256, 512, 64} }
func (s Shape) Valid() bool {
	return s.Version == 1 && s.VCPUs >= 1 && s.VCPUs <= 16 && s.MemoryMiB >= 128 && s.MemoryMiB <= 65536 && s.OverheadMiB >= 128 && s.OverheadMiB <= 65536 && s.DiskMiB >= 1 && s.DiskMiB <= 1048576 && s.SnapshotMiB >= 1 && s.SnapshotMiB <= 1048576 && s.PidsMax >= 16 && s.PidsMax <= 65536
}
func (s Shape) SHA256() string {
	if !s.Valid() {
		return ""
	}
	raw, _ := json.Marshal(s)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func (s Shape) MemoryBudgetMiB() int64 { return s.MemoryMiB + s.OverheadMiB }
func (s Shape) DiskBudgetMiB() int64   { return s.DiskMiB + s.SnapshotMiB }
