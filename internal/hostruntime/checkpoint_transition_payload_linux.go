//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

type transitionPayloadPins struct {
	root              *qualificationWorkspacePin
	directory         *os.File
	directoryIdentity ObjectIdentity
	checkpointID      string
	files             [4]*os.File
	seals             [4]retainedDiskSeal
}

var transitionArtifactNames = [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}

func (p *transitionPayloadPins) Close() {
	if p == nil {
		return
	}
	for _, f := range p.files {
		if f != nil {
			f.Close()
		}
	}
	if p.directory != nil {
		p.directory.Close()
	}
	if p.root != nil {
		p.root.Close()
	}
}
func pinTransitionPayload(ctx context.Context, workspace string, manifest checkpoint.Manifest) (*transitionPayloadPins, error) {
	if !manifest.Valid() {
		return nil, ErrInvalid
	}
	p := &transitionPayloadPins{checkpointID: manifest.CheckpointID}
	failed := true
	defer func() {
		if failed {
			p.Close()
		}
	}()
	var err error
	p.root, err = pinQualificationWorkspace(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(p.root.fd, manifest.CheckpointID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	p.directory = os.NewFile(uintptr(fd), "transition payload directory")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrRecoveryRequired
	}
	p.directoryIdentity = ObjectIdentity{uint64(st.Dev), st.Ino}
	artifacts := [4]checkpoint.Artifact{manifest.Artifacts.Root, manifest.Artifacts.Data, manifest.Artifacts.Memory, manifest.Artifacts.State}
	for i, name := range transitionArtifactNames {
		p.files[i], p.seals[i], err = openRetainedDisk(fd, name, uint32(os.Geteuid()), artifacts[i].Bytes)
		if err != nil {
			return nil, err
		}
		p.seals[i], err = hashRetained(ctx, p.files[i], p.seals[i])
		if err != nil {
			return nil, err
		}
		if p.seals[i].Bytes != artifacts[i].Bytes || p.seals[i].SHA256 != artifacts[i].SHA256 {
			return nil, ErrRecoveryRequired
		}
	}
	if err = p.Revalidate(ctx); err != nil {
		return nil, err
	}
	failed = false
	return p, nil
}
func (p *transitionPayloadPins) InventorySHA256() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-payload-inventory/v1", struct {
		Root, Directory ObjectIdentity
		CheckpointID    string
		Files           [4]retainedDiskSeal
	}{p.root.identity, p.directoryIdentity, p.checkpointID, p.seals})
}
func (p *transitionPayloadPins) Revalidate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.root == nil || p.directory == nil {
		return ErrRecoveryRequired
	}
	var root, named, directory unix.Stat_t
	if unix.Fstat(p.root.fd, &root) != nil || unix.Lstat(p.root.path, &named) != nil || uint64(root.Dev) != p.root.identity.Device || root.Ino != p.root.identity.Inode || named.Dev != root.Dev || named.Ino != root.Ino || root.Mode&0777 != 0700 || root.Uid != uint32(os.Geteuid()) {
		return ErrRecoveryRequired
	}
	if unix.Fstat(int(p.directory.Fd()), &directory) != nil || unix.Fstatat(p.root.fd, p.checkpointID, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || uint64(directory.Dev) != p.directoryIdentity.Device || directory.Ino != p.directoryIdentity.Inode || named.Dev != directory.Dev || named.Ino != directory.Ino || directory.Mode&0777 != 0700 || directory.Uid != uint32(os.Geteuid()) {
		return ErrRecoveryRequired
	}
	for i, name := range transitionArtifactNames {
		var st unix.Stat_t
		if p.files[i] == nil || unix.Fstat(int(p.files[i].Fd()), &st) != nil || unix.Fstatat(int(p.directory.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size != p.seals[i].Bytes || uint64(st.Dev) != p.seals[i].Device || st.Ino != p.seals[i].Inode || named.Dev != st.Dev || named.Ino != st.Ino {
			return ErrRecoveryRequired
		}
	}
	return nil
}
