//go:build linux && (amd64 || arm64)

package guestdesktopbridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func epoch() (string, error) {
	var b [16]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}

// RunSupervised is an explicit separate guest service. Systemd owns its entire
// service cgroup and must use KillMode=control-group; no host process is touched.
func RunSupervised(parent context.Context) error {
	if os.Getuid() != 1000 || os.Getgid() != 1000 || os.Getenv("HOME") != "/data/home/desktop" {
		return guestdesktop.ErrInvalid
	}
	home, e := os.Lstat("/data/home/desktop")
	if e != nil || !home.IsDir() || home.Mode()&os.ModeSymlink != 0 || home.Mode().Perm()&0022 != 0 {
		return guestdesktop.ErrInvalid
	}
	owner, ok := home.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 1000 || owner.Gid != 1000 {
		return guestdesktop.ErrInvalid
	}
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	display, e := epoch()
	if e != nil {
		return e
	}
	// The bridge owns AgentEpoch; this placeholder only validates boot/display.
	epochs := guestdesktop.Epochs{GuestBootID: strings.TrimSpace(string(raw)), AgentEpoch: display, DesktopEpoch: display}
	if epochs.Validate() != nil {
		return guestdesktop.ErrInvalid
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	vnc := exec.CommandContext(ctx, "/usr/bin/Xtigervnc", ":1", "-geometry", "1280x800", "-depth", "24", "-localhost", "yes", "-interface", "127.0.0.1", "-rfbport", "5901", "-SecurityTypes", "None", "-AlwaysShared", "-nolisten", "tcp", "-AcceptCutText=0", "-SendCutText=0")
	vnc.Env = []string{"HOME=/data/home/desktop", "USER=desktop", "LOGNAME=desktop", "PATH=/usr/bin:/bin", "DISPLAY=:1"}
	vnc.Dir = "/data/home/desktop"
	if e = vnc.Start(); e != nil {
		return e
	}
	vncDone := make(chan error, 1)
	go func() { vncDone <- vnc.Wait(); cancel() }()
	defer func() { cancel(); <-vncDone }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if displayOwned(vnc.Process.Pid) {
			c, e := net.DialTimeout("tcp4", "127.0.0.1:5901", time.Second)
			if e == nil {
				var banner [12]byte
				c.SetReadDeadline(time.Now().Add(time.Second))
				_, e = io.ReadFull(c, banner[:])
				c.Close()
				if e == nil && string(banner[:]) == "RFB 003.008\n" {
					break
				}
			}
		}
		if time.Now().After(deadline) {
			return ErrUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	desktop := exec.CommandContext(ctx, "/usr/bin/dbus-run-session", "--", "/usr/bin/startxfce4")
	desktop.Env = vnc.Env
	desktop.Dir = vnc.Dir
	if e = desktop.Start(); e != nil {
		return e
	}
	desktopDone := make(chan error, 1)
	go func() { desktopDone <- desktop.Wait(); cancel() }()
	defer func() { cancel(); <-desktopDone }()
	provider := func(context.Context) (guestdesktop.Epochs, error) {
		if ctx.Err() != nil || !displayOwned(vnc.Process.Pid) {
			return guestdesktop.Epochs{}, ErrUnavailable
		}
		return epochs, nil
	}
	bridge, e := New(ctx, provider)
	if e != nil {
		return e
	}
	listener, e := guestprotocol.ListenVSock(guestdesktop.VSockPort)
	if e != nil {
		return e
	}
	e = bridge.Serve(ctx, listener)
	if errors.Is(e, context.Canceled) && parent.Err() == nil {
		return ErrUnavailable
	}
	return e
}
func displayOwned(pid int) bool {
	file, e := os.Open("/proc/net/tcp")
	if e != nil {
		return false
	}
	defer file.Close()
	raw, e := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if e != nil || len(raw) > 1<<20 {
		return false
	}
	inode := ""
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) > 9 && f[1] == "0100007F:170D" && f[3] == "0A" {
			if inode != "" {
				return false
			}
			inode = f[9]
		}
	}
	if inode == "" {
		return false
	}
	fds, e := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fd"))
	if e != nil || len(fds) > 4096 {
		return false
	}
	for _, f := range fds {
		target, e := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "fd", f.Name()))
		if e == nil && target == "socket:["+inode+"]" {
			return true
		}
	}
	return false
}
