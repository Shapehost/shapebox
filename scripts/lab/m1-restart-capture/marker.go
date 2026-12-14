package main

import (
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
	"golang.org/x/sys/unix"
)

// readMarker opens only revoked.json below the approved DATA directory.
// The caller has already checked DATA's ancestors and mount identity.
func readMarker(data string, target m1review.Target) (m1review.Marker, error) {
	return markerForOwners(data, target, 0, serviceinstall.UID, serviceinstall.GID)
}

// Synthetic fixtures use their own directory and file owners.
func markerForOwners(data string, target m1review.Target, rootUID, uid, gid uint32) (m1review.Marker, error) {
	var empty m1review.Marker
	const name = "revoked.json"
	const limit = 16384
	const flags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !filepath.IsAbs(data) || filepath.Clean(data) != data || data == "/" || target.HostState != data+"/service-agent" ||
		!id.MatchString(target.NodeID) || target.DataDevice == 0 || target.DataInode == 0 {
		return empty, refused
	}
	root, err := unix.Open(data, flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return empty, refused
	}
	defer unix.Close(root)
	var d, s, before unix.Stat_t
	if unix.Fstat(root, &d) != nil || d.Uid != rootUID || d.Mode&07777 != 0700 ||
		uint64(d.Dev) != target.DataDevice || d.Ino != target.DataInode {
		return empty, refused
	}
	state, err := unix.Openat(root, "service-agent", flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return empty, refused
	}
	defer unix.Close(state)
	if unix.Fstat(state, &s) != nil || s.Dev != d.Dev || s.Ino == 0 || s.Ino == d.Ino ||
		s.Uid != uid || s.Gid != gid || s.Mode&07777 != 0700 {
		return empty, refused
	}
	if unix.Fstatat(state, name, &before, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		before.Mode != unix.S_IFREG|0600 || before.Nlink != 1 || before.Uid != uid || before.Gid != gid ||
		before.Dev != d.Dev || before.Ino == 0 || before.Ino == d.Ino || before.Ino == s.Ino ||
		before.Size < 1 || before.Size > limit {
		return empty, refused
	}
	fd, err := unix.Openat(state, name, flags, 0)
	if err != nil {
		return empty, refused
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var current unix.Stat_t
	if unix.Fstat(fd, &current) != nil || !sameMarker(before, current) {
		return empty, refused
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) != before.Size || unix.Fstat(fd, &current) != nil || !sameMarker(before, current) ||
		unix.Fstatat(state, name, &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameMarker(before, current) ||
		unix.Fstatat(root, "service-agent", &current, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameMarker(s, current) ||
		unix.Lstat(data, &current) != nil || !sameMarker(d, current) {
		return empty, refused
	}

	// Match the nodeclient v1 writer. No payload field other than the
	// independently matched node ID may enter the returned observation.
	var record struct {
		Version           int       `json:"version"`
		NodeID            string    `json:"node_id"`
		CertificateSHA256 string    `json:"certificate_sha256"`
		Path              string    `json:"path"`
		ObservedAt        time.Time `json:"observed_at"`
	}
	if jsonv2.Unmarshal(raw, &record, jsonv2.RejectUnknownMembers(true)) != nil || record.Version != 1 ||
		record.NodeID != target.NodeID || !digest.MatchString(record.CertificateSHA256) ||
		!strings.HasPrefix(record.Path, "/") || record.ObservedAt.IsZero() {
		return empty, refused
	}
	return m1review.Marker{Path: target.HostState + "/" + name, NodeID: target.NodeID, Regular: true,
		UID: before.Uid, GID: before.Gid, Mode: uint32(before.Mode & 07777), Device: uint64(before.Dev), Inode: before.Ino}, nil
}

// Reading can update atime. Identity, ownership and change times must hold.
func sameMarker(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
