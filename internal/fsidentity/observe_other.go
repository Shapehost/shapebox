//go:build !linux

package fsidentity

func ObservePath(string, uint64, uint64) (Stamp, error) { return Stamp{}, nil }
func ObserveFD(int, uint64) (Stamp, error)              { return Stamp{}, nil }
