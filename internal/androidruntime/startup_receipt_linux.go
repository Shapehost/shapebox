//go:build linux

package androidruntime

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const receiptDirectory = "agents-cloud-android-startup"

const receiptResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

var startupBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Only a guest-local diagnostic. This process cannot attest its own final
// systemd exit status, service invocation or ownership of the live VMM.
type startupReceipt struct {
	Version        int    `json:"version"`
	GuestBootID    string `json:"guest_boot_id"`
	InvocationID   string `json:"invocation_id"`
	StartupPID     int    `json:"startup_pid"`
	ContainerEpoch string `json:"container_epoch"`
	BeforeBytes    int    `json:"before_bytes"`
	AfterBytes     int    `json:"after_bytes"`
}

func validInvocation(id string) bool {
	return lowerHex(id, 32) && id != strings.Repeat("0", 32)
}

func (r startupReceipt) valid() bool {
	return r.Version == 1 && startupBootID.MatchString(r.GuestBootID) && r.GuestBootID != "00000000-0000-0000-0000-000000000000" &&
		validInvocation(r.InvocationID) && r.StartupPID > 1 &&
		lowerHex(r.ContainerEpoch, 64) && r.BeforeBytes > 0 && r.BeforeBytes <= maxCommandOutput &&
		r.AfterBytes > 0 && r.AfterBytes <= maxCommandOutput
}

func (s startupInspection) receipt(boot, invocation string, pid int) startupReceipt {
	return startupReceipt{
		Version: 1, GuestBootID: boot, InvocationID: invocation, StartupPID: pid,
		ContainerEpoch: s.epoch, BeforeBytes: s.before, AfterBytes: s.after,
	}
}

func currentStartupBoot() (string, error) {
	boot, err := protected("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", ErrUnconfirmed
	}
	raw, err := io.ReadAll(io.LimitReader(boot, 38))
	closed := boot.Close()
	if err != nil || closed != nil || len(raw) != 37 || raw[36] != '\n' {
		return "", ErrUnconfirmed
	}
	return string(raw[:36]), nil
}

func openStartupRun() (int, error) {
	run, err := unix.Open("/run", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, ErrUnconfirmed
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(run, &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		unix.Close(run)
		return -1, ErrUnconfirmed
	}
	return run, nil
}

func publishStartupReceipt(ctx context.Context, sample startupInspection) {
	boot, err := currentStartupBoot()
	if err != nil {
		return
	}
	r := sample.receipt(boot, os.Getenv("INVOCATION_ID"), os.Getpid())
	if !r.valid() {
		return
	}
	run, err := openStartupRun()
	if err != nil {
		return
	}
	defer unix.Close(run)
	_ = r.publishAt(ctx, run, 0)
}

// Never overwrite a record. Only open children of the verified directory,
// with fixed names derived from the validated systemd invocation.
func (r startupReceipt) publishAt(ctx context.Context, run int, uid uint32) error {
	var root, dir, file unix.Stat_t
	if !r.valid() || ctx.Err() != nil || unix.Fstat(run, &root) != nil ||
		root.Mode&unix.S_IFMT != unix.S_IFDIR || root.Uid != uid || root.Mode&0022 != 0 {
		return ErrUnconfirmed
	}
	if err := unix.Mkdirat(run, receiptDirectory, 0700); err != nil && err != unix.EEXIST {
		return ErrUnconfirmed
	}
	fd, err := unix.Openat2(run, receiptDirectory, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: receiptResolve,
	})
	if err != nil {
		return ErrUnconfirmed
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &dir) != nil || dir.Dev != root.Dev || dir.Uid != uid || dir.Mode&07777 != 0700 {
		return ErrUnconfirmed
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) >= 512 {
		return ErrUnconfirmed
	}
	raw = append(raw, '\n')
	temp, final := "."+r.InvocationID+".pending", r.InvocationID+".json"
	out, err := unix.Openat(fd, temp, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrUnconfirmed
	}
	valid := unix.Fstat(out, &file) == nil && file.Uid == uid && file.Nlink == 1 &&
		file.Mode&unix.S_IFMT == unix.S_IFREG && file.Mode&07777 == 0600
	if valid {
		n, e := unix.Write(out, raw)
		valid = e == nil && n == len(raw)
	}
	if unix.Close(out) != nil || !valid || ctx.Err() != nil ||
		unix.Renameat2(fd, temp, fd, final, unix.RENAME_NOREPLACE) != nil {
		_ = unix.Unlinkat(fd, temp, 0)
		return ErrUnconfirmed
	}
	return nil
}
