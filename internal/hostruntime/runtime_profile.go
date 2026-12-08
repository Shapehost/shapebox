package hostruntime

import (
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strconv"
)

func effectiveRuntimeProfile(shape *runtimeprofile.Shape) runtimeprofile.Shape {
	if shape == nil {
		return runtimeprofile.Legacy()
	}
	return *shape
}
func validRuntimeProfile(shape *runtimeprofile.Shape, hash string) bool {
	if shape == nil {
		return hash == ""
	}
	return shape.Valid() && shape.SHA256() == hash
}
func cloneRuntimeProfile(shape *runtimeprofile.Shape) *runtimeprofile.Shape {
	if shape == nil {
		return nil
	}
	copy := *shape
	return &copy
}
func sameRuntimeProfile(a, b *runtimeprofile.Shape) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
func runtimeCgroupLimits(shape runtimeprofile.Shape) map[string]string {
	return map[string]string{"memory.max": strconv.FormatInt((shape.MemoryMiB+shape.OverheadMiB)<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
}
func profileRuntimeHash(shape *runtimeprofile.Shape) string {
	if shape == nil {
		return ""
	}
	return shape.SHA256()
}
func (p Profile) RuntimeShape() runtimeprofile.Shape {
	return effectiveRuntimeProfile(p.RuntimeProfile)
}
