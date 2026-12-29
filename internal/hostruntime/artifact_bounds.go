package hostruntime

import "os"

// Executable/kernel limits stay independent of guest disk capacity. Only pinned
// root/data images may use the configured logical disk budget.
func artifactLimit(p Profile, a Artifact) int64 {
	if p.RuntimeProfile != nil && (a == p.RootFS || a == p.DataDisk) {
		return p.RuntimeShape().DiskMiB << 20
	}
	return 512 << 20
}
func artifactBound(limits []int64) (int64, error) {
	if len(limits) > 1 {
		return 0, ErrInvalid
	}
	bound := int64(512 << 20)
	if len(limits) == 1 {
		bound = limits[0]
	}
	if bound < 1 || bound > 1<<40 {
		return 0, ErrInvalid
	}
	return bound, nil
}
func validateDiskArtifactBudget(p Profile, stat func(string) (os.FileInfo, error)) error {
	var total int64
	for _, a := range []Artifact{p.RootFS, p.DataDisk} {
		st, e := stat(a.Path)
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > p.RuntimeShape().DiskMiB<<20 {
			return ErrInvalid
		}
		total += st.Size()
	}
	if total > p.RuntimeShape().DiskMiB<<20 {
		return ErrInvalid
	}
	return nil
}
