package main

import (
	"strconv"

	"github.com/shapehost/shapebox/internal/installer"
)

type storageObservation struct {
	DataDir   string `json:"data_dir"`
	Target    target `json:"target"`
	Protected bool   `json:"protected_data_reports_runs"`
	FreeBytes uint64 `json:"free_bytes"`
}

type directory struct {
	fd                   int
	uid, gid, mode       uint32
	mount, device, inode uint64
}

type storageProbe struct {
	open     func(parent int, name string) (directory, error)
	close    func(int) error
	capacity func(int) (uuid string, blocks uint64, size int64, err error)
}

// Hold each parent open while walking the fixed tree. Both children
// must belong to the approved DATA mount, even on a same-device bind.
func (p storageProbe) measure(id installer.DataIdentity) (uint64, bool) {
	var parent directory
	for _, name := range []string{"/", "var", "lib", "shapebox"} {
		d, err := p.open(parent.fd, name)
		if err != nil {
			return 0, false
		}
		defer p.close(d.fd)
		if d.uid != 0 || d.gid != 0 || d.mode&0022 != 0 {
			return 0, false
		}
		parent = d
	}
	if parent.mode != 0700 || parent.device != id.DataDevice || parent.inode != id.DataInode ||
		strconv.FormatUint(parent.mount, 10) != id.MountID {
		return 0, false
	}
	for _, name := range []string{"reports", "runs"} {
		d, err := p.open(parent.fd, name)
		if err != nil {
			return 0, false
		}
		defer p.close(d.fd)
		if d.uid != 0 || d.gid != 0 || d.mode != 0700 || d.device != parent.device || d.mount != parent.mount {
			return 0, false
		}
	}
	uuid, blocks, size, err := p.capacity(parent.fd)
	if err != nil || uuid != id.FilesystemUUID || size <= 0 || blocks > ^uint64(0)/uint64(size) {
		return 0, false
	}
	return blocks * uint64(size), true
}
