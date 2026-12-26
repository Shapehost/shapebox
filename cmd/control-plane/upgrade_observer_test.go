//go:build linux || darwin

package main

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInheritedUpgradeObserver(t *testing.T) {
	file := func(t *testing.T, fd int) *os.File {
		t.Helper()
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), "observer")
		t.Cleanup(func() { f.Close() })
		return f
	}
	pair := func(t *testing.T, kind int) (*os.File, *os.File) {
		t.Helper()
		fds, err := unix.Socketpair(unix.AF_UNIX, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		return file(t, fds[0]), file(t, fds[1])
	}
	consumed := func(t *testing.T, f *os.File) {
		t.Helper()
		if f != nil {
			if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("original descriptor still open", err)
			}
		}
	}
	reject := func(t *testing.T, f *os.File) {
		t.Helper()
		c, err := inheritedUpgradeObserver(f)
		if c != nil {
			c.Close()
			t.Fatal("accepted invalid observer")
		}
		if err != errUpgradeObserverFD {
			t.Fatal("unexpected startup error", err)
		}
		consumed(t, f)
	}

	t.Run("stream", func(t *testing.T) {
		first, second := pair(t, unix.SOCK_STREAM)
		a, err := inheritedUpgradeObserver(first)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		consumed(t, first)
		b, err := inheritedUpgradeObserver(second)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		consumed(t, second)
		for _, c := range []*net.UnixConn{a, b} {
			if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		for _, msg := range []string{"offer", "accepted"} {
			if _, err := io.WriteString(a, msg); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(b, buf); err != nil || string(buf) != msg {
				t.Fatal("stream lost bytes", err)
			}
			a, b = b, a
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("peer descriptor leaked", err)
		}
	})
	t.Run("nil", func(t *testing.T) { reject(t, nil) })
	t.Run("closed", func(t *testing.T) {
		f, _ := pair(t, unix.SOCK_STREAM)
		f.Close()
		reject(t, f)
	})
	t.Run("file", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "regular")
		if err != nil {
			t.Fatal(err)
		}
		reject(t, f)
	})
	t.Run("pipe", func(t *testing.T) {
		f, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		reject(t, f)
	})
	t.Run("datagram", func(t *testing.T) {
		f, _ := pair(t, unix.SOCK_DGRAM)
		reject(t, f)
	})
	t.Run("unconnected", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		reject(t, file(t, fd))
	})
	named := func(t *testing.T, name string) {
		t.Helper()
		addr := &net.UnixAddr{Name: name, Net: "unix"}
		l, err := net.ListenUnix("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		f, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		reject(t, f)
		client, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		for _, c := range []*net.UnixConn{client, server} {
			f, err := c.File()
			if err != nil {
				t.Fatal(err)
			}
			reject(t, f)
		}
	}
	t.Run("named", func(t *testing.T) {
		t.Chdir(t.TempDir())
		named(t, "observer.sock")
	})
	if runtime.GOOS == "linux" {
		t.Run("abstract", func(t *testing.T) {
			// A second zero byte hides the suffix in the textual address.
			named(t, "@\x00observer-"+rand.Text())
		})
		t.Run("seqpacket", func(t *testing.T) {
			f, _ := pair(t, unix.SOCK_SEQPACKET)
			reject(t, f)
		})
	}
}
