//go:build linux

package androidruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/androidtext"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type localRunner struct{}
type output struct {
	bytes.Buffer
	overflow bool
}

func (o *output) Write(p []byte) (int, error) {
	if o.Len()+len(p) > 65536 {
		o.overflow = true
		return 0, ErrUnconfirmed
	}
	return o.Buffer.Write(p)
}
func (localRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, binary, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=/data/runtime/adb"}
	c.WaitDelay = time.Second
	var out output
	c.Stdout = &out
	c.Stderr = io.Discard
	if c.Run() != nil || out.overflow {
		return nil, ErrUnconfirmed
	}
	return out.Bytes(), nil
}
func protected(path string) (*os.File, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, ErrUnconfirmed
	}
	return f, nil
}
func (localRunner) VerifyArchive() error {
	f, e := protected("/data/import/redroid.tar")
	if e != nil {
		return e
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || before.Size() != 2097311744 {
		return ErrUnconfirmed
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(f, before.Size()+1)); e != nil {
		return ErrUnconfirmed
	}
	after, e := f.Stat()
	if e != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || hex.EncodeToString(h.Sum(nil)) != ArchiveSHA256 {
		return ErrUnconfirmed
	}
	return nil
}
func (localRunner) VerifyStorage() error {
	var device uint64
	for _, p := range []string{"/data", "/data/android", "/data/runtime", "/data/runtime/docker", "/data/runtime/containerd", "/data/import"} {
		resolved, e := filepath.EvalSymlinks(p)
		st, se := os.Stat(p)
		if e != nil || se != nil || resolved != p || !st.IsDir() || ((p != "/data/android" && (st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0)) || (p == "/data/android" && (st.Sys().(*syscall.Stat_t).Uid != 0 && st.Sys().(*syscall.Stat_t).Uid != 1000 || st.Mode().Perm()&0002 != 0))) {
			return ErrUnconfirmed
		}
		d := uint64(st.Sys().(*syscall.Stat_t).Dev)
		if p == "/data" {
			device = d
		} else if d != device {
			return ErrUnconfirmed
		}
	}
	mf, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return ErrUnconfirmed
	}
	defer mf.Close()
	raw, e := io.ReadAll(io.LimitReader(mf, 65537))
	if e != nil || len(raw) > 65536 {
		return ErrUnconfirmed
	}
	return VerifyStorageMounts(raw)
}

// VerifyStorageMounts binds these mountinfo bytes to actual block nodes and the
// currently mounted root/data devices. It is shared by startup and readiness;
// accepting the kernel's /dev/root label never substitutes for device identity.
func VerifyStorageMounts(raw []byte) error {
	resolved, e := filepath.EvalSymlinks("/data")
	data, de := os.Stat("/data")
	if e != nil || de != nil || resolved != "/data" || !data.IsDir() {
		return ErrUnconfirmed
	}
	device := uint64(data.Sys().(*syscall.Stat_t).Dev)
	root, e := os.Stat("/")
	if e != nil {
		return ErrUnconfirmed
	}
	rootDevice := uint64(root.Sys().(*syscall.Stat_t).Dev)
	if rootDevice == device {
		return ErrUnconfirmed
	}
	rootID, e := blockDeviceIdentity("/dev/vda", rootDevice)
	if e != nil {
		return e
	}
	dataID, e := blockDeviceIdentity("/dev/vdb", device)
	if e != nil {
		return e
	}
	return verifyMountIdentity(raw, rootID, dataID)
}

// O_PATH inspects the node without opening the block device for I/O. A source
// name such as /dev/root is never itself proof of the mounted device identity.
func blockDeviceIdentity(path string, mountedDevice uint64) (string, error) {
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return "", ErrUnconfirmed
	}
	fd, e := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", ErrUnconfirmed
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK || st.Uid != 0 || st.Rdev != mountedDevice {
		return "", ErrUnconfirmed
	}
	return fmt.Sprintf("%d:%d", unix.Major(st.Rdev), unix.Minor(st.Rdev)), nil
}

// Run is a bounded guest-only startup. It refuses to run outside the fixed
// Firecracker disk layout and serializes concurrent service/manual invocations.
func Run(ctx context.Context) (err error) {
	stage := startupStage("startup_identity")
	defer func() {
		if err != nil {
			var detail startupStageError
			if !errors.As(err, &detail) {
				err = startupStageError{stage}
			}
		}
	}()

	if os.Geteuid() != 0 {
		return ErrUnconfirmed
	}
	stage = "startup_lock"
	f, e := os.OpenFile("/run/agents-cloud-android-startup.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrUnconfirmed
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return ErrUnconfirmed
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return ErrUnconfirmed
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	stage = "storage"
	r := localRunner{}
	if r.VerifyStorage() != nil {
		return ErrUnconfirmed
	}
	stage = "docker_info"
	raw, e := r.Run(ctx, "/usr/bin/docker", "info", "--format", "{{json .}}")
	var info struct{ DockerRootDir, Driver string }
	if e != nil || json.Unmarshal(raw, &info) != nil || info.DockerRootDir != "/data/runtime/docker" || info.Driver != "overlay2" {
		return ErrUnconfirmed
	}
	if e := Start(ctx, r); e != nil {
		return e
	}
	stage = "adb_connect"
	ready, stop := context.WithTimeout(ctx, 180*time.Second)
	defer stop()
	for {
		b, e := r.Run(ready, "/usr/bin/adb", "connect", "127.0.0.1:5555")
		if e == nil && (strings.TrimSpace(string(b)) == "connected to 127.0.0.1:5555" || strings.TrimSpace(string(b)) == "already connected to 127.0.0.1:5555") {
			stage = "text_helper"
			return setupTextHelper(ready, r)
		}
		select {
		case <-ready.Done():
			return ErrUnconfirmed
		case <-time.After(time.Second):
		}
	}

}

func setupTextHelper(ctx context.Context, r localRunner) error {
	raw, err := r.Run(ctx, "/usr/bin/docker", "inspect", "--type", "container", Container)
	var containers []container
	if err != nil || json.Unmarshal(raw, &containers) != nil || len(containers) != 1 {
		return ErrUnconfirmed
	}
	id := containers[0].ID
	for {
		raw, err = r.Run(ctx, "/usr/bin/docker", androidtext.RootArgs(id, "/system/bin/getprop", "sys.boot_completed")...)
		if err == nil && strings.TrimSpace(string(raw)) == "1" {
			break
		}
		select {
		case <-ctx.Done():
			return ErrUnconfirmed
		case <-time.After(time.Second):
		}
	}
	return androidtext.Setup(ctx, r.Run, id)
}
