//go:build linux

// guest-bootstrap is the immutable initramfs PID1. It never executes a program
// from the restored disk until the host-directed identity gate completes.
package main

import (
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

func main() {
	if e := boot(); e != nil {
		fmt.Fprintln(os.Stderr, "agents-cloud bootstrap refused boot")
		_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
		for {
			time.Sleep(time.Hour)
		}
	}
}
func boot() error {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 1 {
		return errors.New("bootstrap requires PID1")
	}
	unix.Umask(0077)
	for _, path := range []string{"/dev", "/proc", "/newroot"} {
		if e := os.MkdirAll(path, 0755); e != nil {
			return e
		}
	}
	if e := unix.Mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID, "mode=0755"); e != nil {
		return e
	}
	if e := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); e != nil {
		return e
	}
	f, e := os.Open("/proc/cmdline")
	if e != nil {
		return e
	}
	var b [8193]byte
	n, e := f.Read(b[:])
	f.Close()
	if e != nil || n > 8192 {
		return errors.New("boot arguments unavailable")
	}
	identity, e := guestbootstrap.ParseKernelArgs(string(b[:n]))
	if e != nil {
		return e
	}
	var mounted bool
	for attempt := 0; attempt < 100; attempt++ {
		e = unix.Mount("/dev/vda", "/newroot", "ext4", 0, "")
		if e == nil {
			mounted = true
			break
		}
		if e != unix.ENOENT && e != unix.ENXIO {
			return e
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !mounted {
		return errors.New("root device unavailable")
	}
	if identity != nil {
		if _, e = guestbootstrap.ResetIdentity("/newroot", *identity); e != nil {
			return e
		}
	}
	// Never run helpers, generators or init from the restored root before this
	// point. Normal boot preserves identity; fork mode completed its durable gate.
	if e = unix.Unmount("/proc", 0); e != nil {
		return e
	}
	if e = unix.Unmount("/dev", 0); e != nil {
		return e
	}
	if e = unix.Chdir("/newroot"); e != nil {
		return e
	}
	if e = unix.Mount("/newroot", "/", "", unix.MS_MOVE, ""); e != nil {
		return e
	}
	if e = unix.Chroot("."); e != nil {
		return e
	}
	if e = unix.Chdir("/"); e != nil {
		return e
	}
	return unix.Exec("/sbin/init", []string{"/sbin/init"}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"})
}
