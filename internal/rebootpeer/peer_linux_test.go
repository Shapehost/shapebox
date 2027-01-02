package rebootpeer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testPair(t *testing.T, kind int) (*os.File, *os.File) {
	t.Helper()
	f, e := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	a, b := os.NewFile(uintptr(f[0]), "a"), os.NewFile(uintptr(f[1]), "b")
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestRebootPeerRefusals(t *testing.T) {
	for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM, unix.SOCK_SEQPACKET} {
		a, _ := testPair(t, kind)
		if p, e := Inherit(a); e == nil || p != nil {
			t.Fatal("accepted a self-created endpoint")
		}
		if _, e := a.Stat(); !errors.Is(e, os.ErrClosed) {
			t.Fatal("descriptor not consumed")
		}
	}
	if p, e := Inherit(nil); p != nil || e == nil {
		t.Fatal("missing descriptor")
	}
	if (*Peer)(nil).Live() || (*Peer)(nil).Close() == nil {
		t.Fatal("accepted empty peer")
	}
	for _, pin := range []string{"", strings.Repeat("a", 63), strings.Repeat("F", 64), strings.Repeat("0", 64), strings.Repeat("x", 64)} {
		if ValidDigest(pin) {
			t.Fatal("accepted digest")
		}
	}
}

func peerFixture(t *testing.T, role string) {
	t.Helper()
	p, e := Inherit(os.NewFile(3, "peer"))
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	fmt.Print("R")
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	c, e := p.Authenticate(ctx, os.Getenv("SHAPEBOX_PEER_DIGEST"), role == "server")
	if e != nil {
		if c != nil || p.Live() {
			t.Fatal("failed peer remained live")
		}
		fmt.Print("F")
		return
	}
	fmt.Print("A")
	var b [1]byte
	for {
		if _, e := io.ReadFull(os.Stdin, b[:]); e != nil {
			t.Fatal(e)
		}
		switch b[0] {
		case 'L':
			if !p.Live() {
				t.Fatal("lost reviewed peer")
			}
		case 'D':
			if p.Live() || p.Live() {
				t.Fatal("lost peer reusable")
			}
		case 'Q':
			return
		case 'S':
			if n, e := c.Write([]byte("X")); e != nil || n != 1 {
				t.Fatal("send")
			}
		case 'R':
			if _, e := io.ReadFull(c, b[:]); e != nil || b[0] != 'X' {
				t.Fatal("receive")
			}
		default:
			t.Fatal("unexpected instruction")
		}
		fmt.Print("K")
	}
}

type peerChild struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func (c *peerChild) read(t *testing.T, want byte) {
	t.Helper()
	var b [1]byte
	if _, e := io.ReadFull(c.out, b[:]); e != nil || b[0] != want {
		t.Fatalf("peer got %q with %v, want %q", b[0], e, want)
	}
}
func (c *peerChild) step(t *testing.T, in byte) {
	t.Helper()
	if _, e := c.in.Write([]byte{in}); e != nil {
		t.Fatal(e)
	}
	if in != 'Q' {
		c.read(t, 'K')
	}
}
func (c *peerChild) wait(t *testing.T) {
	t.Helper()
	body, e := io.ReadAll(io.LimitReader(c.out, 4096))
	if err := c.cmd.Wait(); err != nil || e != nil {
		t.Fatalf("fixture failed %v %v %s", err, e, body)
	}
}

func TestRebootPeer(t *testing.T) {
	if role := os.Getenv("SHAPEBOX_REBOOT_PEER_TEST"); role != "" {
		peerFixture(t, role)
		return
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires root sibling fixtures")
	}
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	src, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	binary := filepath.Join(t.TempDir(), "reviewed")
	dst, e := os.OpenFile(binary, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0500)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	if _, e = io.Copy(io.MultiWriter(dst, h), src); e != nil || dst.Chmod(0555) != nil || dst.Close() != nil {
		t.Fatal("prepare test executable")
	}
	pin := hex.EncodeToString(h.Sum(nil))
	for _, which := range []string{"success", "wrong_server", "wrong_client", "extra_byte", "peer_exit"} {
		t.Run(which, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
			defer cancel()
			start := func(role string, f *os.File, expected string) *peerChild {
				cmd := exec.CommandContext(ctx, binary, "-test.run=^TestRebootPeer$")
				cmd.Env = append(os.Environ(), "SHAPEBOX_REBOOT_PEER_TEST="+role, "SHAPEBOX_PEER_DIGEST="+expected)
				cmd.ExtraFiles = []*os.File{f}
				cmd.Stderr = os.Stderr
				in, e := cmd.StdinPipe()
				if e != nil {
					t.Fatal(e)
				}
				out, e := cmd.StdoutPipe()
				if e != nil {
					t.Fatal(e)
				}
				if e = cmd.Start(); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if cmd.ProcessState == nil {
						cancel()
						cmd.Wait()
					}
				})
				c := &peerChild{cmd, in, out}
				c.read(t, 'R')
				return c
			}
			a, b := testPair(t, unix.SOCK_STREAM)
			sp, cp := pin, pin
			if which == "wrong_server" {
				sp = strings.Repeat("d", 64)
			}
			if which == "wrong_client" {
				cp = strings.Repeat("c", 64)
			}
			server := start("server", a, cp)
			if which != "peer_exit" {
				a.Close()
			}
			client := start("client", b, sp)
			b.Close()
			if which == "wrong_client" {
				server.read(t, 'F')
				server.wait(t)
				client.read(t, 'F')
				client.wait(t)
				return
			}
			server.read(t, 'A')
			if which == "wrong_server" {
				client.read(t, 'F')
				client.wait(t)
				server.step(t, 'D')
				server.step(t, 'Q')
				server.wait(t)
				return
			}
			client.read(t, 'A')
			client.step(t, 'L')
			server.step(t, 'L')
			server.step(t, 'S')
			if which == "extra_byte" {
				client.step(t, 'D')
				client.step(t, 'R')
				client.step(t, 'D')
			} else {
				client.step(t, 'R')
				client.step(t, 'L')
			}
			server.step(t, 'Q')
			server.wait(t)
			client.step(t, 'D')
			client.step(t, 'Q')
			client.wait(t)
		})
	}
}
