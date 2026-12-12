// Package fsidentity binds a device to its boot and superblock. The inode,
// ownership and contents are checked separately by the caller.
package fsidentity

import "regexp"

type Stamp struct {
	BootID         string `json:"boot_id,omitempty"`
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
}

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func ValidUUID(s string) bool {
	return uuid.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

func (s Stamp) Valid() bool {
	return s == (Stamp{}) || ValidUUID(s.BootID) && ValidUUID(s.FilesystemUUID)
}

// Matches accepts a device change only between known different boots on the
// same filesystem. Legacy records never acquire a new identity on read.
func (s Stamp) Matches(recorded, live uint64, now Stamp) bool {
	if s == (Stamp{}) {
		return recorded == live
	}
	return s.Valid() && now.Valid() && s.FilesystemUUID == now.FilesystemUUID && (s.BootID != now.BootID || recorded == live)
}

func (s Stamp) MatchesPath(path string, recorded, live, inode uint64) bool {
	if s == (Stamp{}) {
		return recorded == live
	}
	now, err := ObservePath(path, live, inode)
	return err == nil && s.Matches(recorded, live, now)
}
