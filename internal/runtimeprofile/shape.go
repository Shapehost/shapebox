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
	// Network is omitted when zero, so every pre-existing shape keeps its
	// JSON and SHA256 identity; zero selects DefaultNetworkLimits.
	Network NetworkLimits `json:"network,omitzero"`
}

func Legacy() Shape {
	return Shape{Version: 1, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512, PidsMax: 64}
}
func (s Shape) Valid() bool {
	return s.Version == 1 && s.VCPUs >= 1 && s.VCPUs <= 16 && s.MemoryMiB >= 128 && s.MemoryMiB <= 65536 && s.OverheadMiB >= 128 && s.OverheadMiB <= 65536 && s.DiskMiB >= 1 && s.DiskMiB <= 1048576 && s.SnapshotMiB >= 1 && s.SnapshotMiB <= 1048576 && s.PidsMax >= 16 && s.PidsMax <= 65536 && s.Network.Valid()
}
func (s Shape) SHA256() string {
	if !s.Valid() {
		return ""
	}
	raw, _ := json.Marshal(s)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// EffectiveNetworkLimits is the limit set applied to a restricted guest network.
func (s Shape) EffectiveNetworkLimits() NetworkLimits { return s.Network.Effective() }
func (s Shape) MemoryBudgetMiB() int64                { return s.MemoryMiB + s.OverheadMiB }
func (s Shape) DiskBudgetMiB() int64                  { return s.DiskMiB + s.SnapshotMiB }
