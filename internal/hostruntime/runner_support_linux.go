//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type serialBound struct {
	mu       sync.Mutex
	size     int
	exceeded bool
	// tail, when set, keeps a durable escaped tail of the accepted bytes
	// (console_tail_linux.go). It never changes what Write accepts.
	tail *consoleTail
}

func (b *serialBound) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size+len(p) > 2<<20 {
		b.exceeded = true
		return 0, errors.New("serial limit exceeded")
	}
	b.size += len(p)
	b.tail.write(p)
	return len(p), nil
}

// boundedCommandFailure keeps the historical fixed error text and records
// only the program's base name and exit status (CKP-12); the command's
// arguments and output are never retained.
func boundedCommandFailure(text, binary string, err error) error {
	exit := -1
	var status *exec.ExitError
	if errors.As(err, &status) {
		exit = status.ExitCode()
	}
	return &hostCommandError{text: text, program: filepath.Base(binary), exit: exit}
}
func (b *serialBound) over() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.exceeded }
func fixedCommand(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ip", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	if lock := createWindowLock(ctx); lock != nil {
		cmd.ExtraFiles = []*os.File{lock}
	}
	var output serialBound
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Run(); err != nil {
		return boundedCommandFailure("network namespace command failed", "/usr/sbin/ip", err)
	}
	return nil
}
func copyPinned(ctx context.Context, a Artifact, dest string, mode os.FileMode, uid, gid uint32, limits ...int64) error {
	maximum, err := artifactBound(limits)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Open(a.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	source := os.NewFile(uintptr(fd), a.Path)
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maximum {
		return errors.New("invalid template")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	var out *os.File
	var staged *damageStageFile
	if stage, ok := ctx.Value(damageStageKey{}).(*damageStage); ok {
		staged = stage.files[dest]
		if len(stage.dirs) == 0 || staged == nil || staged.reader != nil || staged.artifact != a || staged.uid != uid || staged.gid != gid || staged.mode != uint32(mode) {
			return ErrRecoveryRequired
		}
		out, err = staged.open(unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY)
	} else {
		out, err = os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
	if err != nil {
		return err
	}
	defer out.Close()
	hash := sha256.New()
	buffer := make([]byte, 1<<20)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			if total == 0 && staged == nil {
				return cancelEmptyArtifact(out, err)
			}
			return err
		}
		n, e := source.Read(buffer)
		if n > 0 {
			if int64(n) > info.Size()-total {
				return errors.New("template grew")
			}
			hash.Write(buffer[:n])
			if err = ctx.Err(); err != nil {
				if total == 0 && staged == nil {
					return cancelEmptyArtifact(out, err)
				}
				return err
			}
			if _, err = out.Write(buffer[:n]); err != nil {
				return err
			}
			total += int64(n)
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
	}
	if total != info.Size() || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
		return errors.New("template checksum changed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = setArtifactOwnerAndMode(ctx, out, uid, gid, mode); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if staged != nil {
		if err = staged.pin(out, total); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Both copy and clone check the launch budget before handing off ownership.
// A slow ownership change must not start another metadata operation on expiry.
func setArtifactOwnerAndMode(ctx context.Context, out *os.File, uid, gid uint32, mode os.FileMode) error {
	// Clone timing is recorded after verification. The budget may
	// expire during that transition, before the first metadata change.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.Chown(int(uid), int(gid)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.Chmod(mode); err != nil {
		return err
	}
	return ctx.Err()
}

func absent(path string) error {
	_, err := os.Lstat(path)
	if !errors.Is(err, os.ErrNotExist) {
		return errors.New("runtime resource already exists or cannot be inspected")
	}
	return nil
}
func containsWord(s, w string) bool {
	for _, v := range strings.Fields(s) {
		if v == w {
			return true
		}
	}
	return false
}
func waitTick(ctx context.Context) error {
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func verifyRuntime(proc, jail, cg, ns string, p Profile, e *Evidence) error {
	if err := verifyRuntimeIsolation(proc, jail, cg, ns, p, e); err != nil {
		return err
	}
	if e.GuestBootID == "" {
		return errors.New("guest boot identity missing")
	}
	return nil
}

// verifyRuntimeIsolation validates host-enforced boundaries without requiring
// guest execution. Snapshot loads are deliberately paused at this boundary.
func verifyRuntimeIsolation(proc, jail, cg, ns string, p Profile, e *Evidence) error {
	tasks, err := os.ReadDir(proc + "/task")
	if err != nil || len(tasks) == 0 {
		return errors.New("runtime threads unavailable")
	}
	for _, task := range tasks {
		data, err := os.ReadFile(proc + "/task/" + task.Name() + "/status")
		if err != nil {
			return err
		}
		fields := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		if fields["Seccomp"] != "2" {
			return errors.New("runtime seccomp missing")
		}
		for _, check := range []struct {
			field string
			value uint32
		}{{"Uid", p.UID}, {"Gid", p.GID}} {
			values := strings.Fields(fields[check.field])
			if len(values) != 4 {
				return errors.New("runtime identity unavailable")
			}
			for _, v := range values {
				if v != strconv.FormatUint(uint64(check.value), 10) {
					return errors.New("runtime privilege mismatch")
				}
			}
		}
	}
	e.RuntimeUID = p.UID
	e.SeccompMode = 2
	root, err := os.Stat(proc + "/root")
	if err != nil {
		return err
	}
	expected, err := os.Stat(jail)
	if err != nil || !os.SameFile(root, expected) {
		return errors.New("runtime chroot mismatch")
	}
	e.ChrootVerified = true
	current, err := os.Stat(proc + "/ns/net")
	if err != nil {
		return err
	}
	reserved, err := os.Stat(ns)
	if err != nil || !os.SameFile(current, reserved) {
		return errors.New("runtime network namespace mismatch")
	}
	host, err := os.Stat("/proc/self/ns/net")
	if err != nil || os.SameFile(current, host) {
		return errors.New("runtime shares host network")
	}
	e.NetworkNamespaceVerified = true
	e.CgroupLimits = map[string]string{}
	for name, want := range runtimeCgroupLimits(p.RuntimeShape()) {
		data, err := os.ReadFile(cg + "/" + name)
		if err != nil || strings.TrimSpace(string(data)) != want {
			return errors.New("runtime cgroup limit mismatch")
		}
		e.CgroupLimits[name] = strings.TrimSpace(string(data))
	}
	data, err := os.ReadFile(cg + "/cgroup.procs")
	if err != nil || !containsWord(string(data), filepath.Base(proc)) {
		return errors.New("runtime cgroup membership mismatch")
	}
	e.CgroupVerified = true
	return nil
}
