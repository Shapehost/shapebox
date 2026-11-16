//go:build linux

package androidtext

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"syscall"
)

// Setup is trusted startup only; no tenant chooses a path, package or artifact.
func Setup(ctx context.Context, run Runner, container string) error {
	if !containerID.MatchString(container) {
		return ErrUnconfirmed
	}
	f, err := os.OpenFile(HostAPK, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrUnconfirmed
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return ErrUnconfirmed
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, 1<<20+1)); err != nil || hex.EncodeToString(h.Sum(nil)) != APKHash {
		return ErrUnconfirmed
	}
	return setup(ctx, run, container)
}
func setup(ctx context.Context, run Runner, container string) error {
	call := func(args ...string) ([]byte, error) {
		return run(ctx, "/usr/bin/docker", RootArgs(container, args...)...)
	}
	dir := "/data/agents-cloud-managed"
	raw, err := call("/system/bin/toybox", "stat", "-c", "%F:%u:%a", dir)
	if err != nil {
		if _, err = call("/system/bin/mkdir", "-m", "0700", dir); err != nil {
			return ErrUnconfirmed
		}
		raw, err = call("/system/bin/toybox", "stat", "-c", "%F:%u:%a", dir)
	}
	if err != nil || strings.TrimSpace(string(raw)) != "directory:0:700" {
		return ErrUnconfirmed
	}
	raw, err = call("/system/bin/toybox", "stat", "-c", "%F:%u:%h", ContainerAPK)
	if err != nil {
		if _, err = run(ctx, "/usr/bin/docker", "cp", HostAPK, container+":"+ContainerAPK); err != nil {
			return ErrUnconfirmed
		}
		raw, err = call("/system/bin/toybox", "stat", "-c", "%F:%u:%h", ContainerAPK)
	}
	if err != nil || strings.TrimSpace(string(raw)) != "regular file:0:1" {
		return ErrUnconfirmed
	}
	raw, err = call("/system/bin/toybox", "sha256sum", ContainerAPK)
	if err != nil || strings.TrimSpace(string(raw)) != APKHash+"  "+ContainerAPK {
		return ErrUnconfirmed
	}
	raw, err = call("/system/bin/pm", "install", "-r", ContainerAPK)
	if err != nil || strings.TrimSpace(string(raw)) != "Success" {
		return ErrUnconfirmed
	}
	if _, err = call("/system/bin/ime", "enable", "--user", "0", Component); err != nil {
		return ErrUnconfirmed
	}
	if _, err = call("/system/bin/ime", "set", "--user", "0", Component); err != nil {
		return ErrUnconfirmed
	}
	_, err = Verify(ctx, run, container)
	return err
}
