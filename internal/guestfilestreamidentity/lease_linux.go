//go:build linux

// Package guestfilestreamidentity binds APK consumption to the live, independent
// file-stream service. The connection is a cancellation lease, not an install receipt.
package guestfilestreamidentity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const Directory = "/run/agents-cloud-file-stream-identity"

var errIdentity = errors.New("file-stream identity unavailable")

type message struct {
	Challenge string `json:"challenge"`
	Boot      string `json:"boot"`
	Epoch     string `json:"epoch"`
}

func secure(path string, socket bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	var s unix.Stat_t
	if unix.Lstat(path, &s) != nil || s.Uid != 0 || st.Mode().Perm()&0077 != 0 || st.Mode()&os.ModeSymlink != 0 {
		return errIdentity
	}
	if socket {
		if st.Mode()&os.ModeSocket == 0 {
			return errIdentity
		}
	} else if !st.IsDir() {
		return errIdentity
	}
	return nil
}
func peer(c *net.UnixConn) error {
	raw, e := c.SyscallConn()
	if e != nil {
		return e
	}
	var inner error
	e = raw.Control(func(fd uintptr) {
		p, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e != nil {
			inner = e
		} else if p.Uid != 0 {
			inner = errIdentity
		}
	})
	if e != nil {
		return e
	}
	return inner
}
func read(c *net.UnixConn, m *message) error {
	var n [2]byte
	if _, e := io.ReadFull(c, n[:]); e != nil {
		return e
	}
	size := int(n[0])<<8 | int(n[1])
	if size < 1 || size > 512 {
		return errIdentity
	}
	b := make([]byte, size)
	if _, e := io.ReadFull(c, b); e != nil {
		return e
	}
	return json.Unmarshal(b, m)
}
func write(c *net.UnixConn, m message) error {
	b, e := json.Marshal(m)
	if e != nil || len(b) > 512 {
		return errIdentity
	}
	_, e = c.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
	return e
}

// Serve publishes only to local root callers. A protected lock prevents another
// instance from replacing an active socket. Closing the returned function joins
// all lease handlers before releasing ownership.
func Serve(ctx context.Context, boot, epoch string) (func(), error) {
	return serve(ctx, Directory, boot, epoch)
}
func serve(ctx context.Context, dir, boot, epoch string) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, errIdentity
	}
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := secure(dir, false); e != nil {
		return nil, e
	}
	fd, e := unix.Open(filepath.Join(dir, "owner.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return nil, errIdentity
	}
	path := filepath.Join(dir, "identity.sock")
	if _, e = os.Lstat(path); e == nil {
		if e = secure(path, true); e == nil {
			e = os.Remove(path)
		}
	} else if os.IsNotExist(e) {
		e = nil
	}
	if e != nil {
		unix.Close(fd)
		return nil, e
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		unix.Close(fd)
		return nil, e
	}
	l.SetUnlinkOnClose(false)
	if e = os.Chmod(path, 0600); e != nil {
		l.Close()
		unix.Close(fd)
		return nil, e
	}
	owned, _ := os.Lstat(path)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, e := l.AcceptUnix()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				if peer(c) != nil {
					return
				}
				var m message
				if read(c, &m) != nil || len(m.Challenge) != 64 || m.Boot != boot || m.Epoch != epoch {
					return
				}
				if _, e := hex.DecodeString(m.Challenge); e != nil {
					return
				}
				if write(c, m) != nil {
					return
				}
				c.SetDeadline(time.Now().Add(35 * time.Second))
				var one [1]byte
				c.Read(one[:])
			}()
		}
	}()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	var once sync.Once
	close := func() {
		once.Do(func() {
			cancel()
			l.Close()
			wg.Wait()
			stop()
			if current, e := os.Lstat(path); e == nil && os.SameFile(owned, current) {
				os.Remove(path)
			}
			unix.Close(fd)
		})
	}
	return close, nil
}

// Acquire cancels the returned context on service loss, replacement or expiry.
// Callers must keep the lease until the actual subprocess has been reaped.
func Acquire(ctx context.Context, boot, epoch string) (context.Context, func(), error) {
	return acquire(ctx, Directory, boot, epoch)
}
func acquire(ctx context.Context, dir, boot, epoch string) (context.Context, func(), error) {
	if secure(dir, false) != nil {
		return nil, nil, errIdentity
	}
	path := filepath.Join(dir, "identity.sock")
	if secure(path, true) != nil {
		return nil, nil, errIdentity
	}
	before, e := os.Lstat(path)
	if e != nil {
		return nil, nil, e
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	raw, e := d.DialContext(ctx, "unix", path)
	if e != nil {
		return nil, nil, e
	}
	c := raw.(*net.UnixConn)
	fail := func() (context.Context, func(), error) { c.Close(); return nil, nil, errIdentity }
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(before, after) || peer(c) != nil {
		return fail()
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return fail()
	}
	want := message{hex.EncodeToString(nonce[:]), boot, epoch}
	if write(c, want) != nil {
		return fail()
	}
	var got message
	if read(c, &got) != nil || got != want {
		return fail()
	}
	c.SetDeadline(time.Now().Add(35 * time.Second))
	lease, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lease, func() { c.Close() })
	done := make(chan struct{})
	go func() { defer close(done); var b [1]byte; c.Read(b[:]); cancel() }()
	return lease, func() { cancel(); c.Close(); <-done; stop() }, nil
}
