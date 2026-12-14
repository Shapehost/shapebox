package serviceinstall

import "golang.org/x/sys/unix"

func openRetirementEntry(parent int, name string, flags int) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: uint64(flags), Resolve: drainResolve | unix.RESOLVE_NO_XDEV})
}
