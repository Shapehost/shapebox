//go:build linux

package androidruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	data, root := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		sep := -1
		for i, v := range f {
			if v == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(f) < sep+4 {
			return ErrUnconfirmed
		}
		if f[4] == "/data" {
			if data || f[3] != "/" || f[sep+1] != "ext4" || f[sep+2] != "/dev/vdb" {
				return ErrUnconfirmed
			}
			data = true
		}
		if f[4] == "/" {
			if root || f[3] != "/" || f[sep+1] != "ext4" || f[sep+2] != "/dev/vda" {
				return ErrUnconfirmed
			}
			root = true
		}
	}
	if !data || !root {
		return ErrUnconfirmed
	}
	return nil
}

// Run is a bounded guest-only startup. It refuses to run outside the fixed
// Firecracker disk layout and serializes concurrent service/manual invocations.
func Run(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return ErrUnconfirmed
	}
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
	r := localRunner{}
	if r.VerifyStorage() != nil {
		return ErrUnconfirmed
	}
	raw, e := r.Run(ctx, "/usr/bin/docker", "info", "--format", "{{json .}}")
	var info struct{ DockerRootDir, Driver string }
	if e != nil || json.Unmarshal(raw, &info) != nil || info.DockerRootDir != "/data/runtime/docker" || info.Driver != "overlay2" {
		return ErrUnconfirmed
	}
	if e := Start(ctx, r); e != nil {
		return e
	}
	ready, stop := context.WithTimeout(ctx, 180*time.Second)
	defer stop()
	for {
		b, e := r.Run(ready, "/usr/bin/adb", "connect", "127.0.0.1:5555")
		if e == nil && (strings.TrimSpace(string(b)) == "connected to 127.0.0.1:5555" || strings.TrimSpace(string(b)) == "already connected to 127.0.0.1:5555") {
			return nil
		}
		select {
		case <-ready.Done():
			return ErrUnconfirmed
		case <-time.After(time.Second):
		}
	}

}
