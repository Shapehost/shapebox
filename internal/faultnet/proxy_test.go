package faultnet

import (
	"bufio"
	"errors"
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, e := r.ReadString('\n')
					if e != nil {
						return
					}
					c.Write([]byte(line))
				}
			}()
		}
	}()
	return l.Addr().String()
}

func roundTrip(addr string, timeout time.Duration) error {
	c, e := net.DialTimeout("tcp", addr, timeout)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, e = c.Write([]byte("ping\n")); e != nil {
		return e
	}
	line, e := bufio.NewReader(c).ReadString('\n')
	if e != nil {
		return e
	}
	if line != "ping\n" {
		return errors.New("corrupt echo")
	}
	return nil
}

func TestProxyForwardRefuseBlackholeAndRestore(t *testing.T) {
	p, e := Listen(echoServer(t))
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	if e = roundTrip(p.Addr(), time.Second); e != nil {
		t.Fatal("forward", e)
	}
	// An established session is severed when the fault begins.
	held, e := net.Dial("tcp", p.Addr())
	if e != nil {
		t.Fatal(e)
	}
	defer held.Close()
	held.Write([]byte("a\n"))
	held.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = bufio.NewReader(held).ReadString('\n'); e != nil {
		t.Fatal("held session", e)
	}
	p.Set(Refuse)
	held.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = held.Read(make([]byte, 1)); e == nil {
		t.Fatal("existing session survived refuse")
	}
	if e = roundTrip(p.Addr(), 500*time.Millisecond); e == nil {
		t.Fatal("refused round trip succeeded")
	}
	p.Set(Blackhole)
	start := time.Now()
	e = roundTrip(p.Addr(), 300*time.Millisecond)
	var ne net.Error
	if !errors.As(e, &ne) || !ne.Timeout() || time.Since(start) < 250*time.Millisecond {
		t.Fatal("blackhole must time out, not refuse", e)
	}
	p.Set(Forward)
	if e = roundTrip(p.Addr(), time.Second); e != nil {
		t.Fatal("restore", e)
	}
	if p.Accepted() < 4 {
		t.Fatal("accept accounting", p.Accepted())
	}
	if e = p.Close(); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(p.Close(), ErrClosed) {
		t.Fatal("double close")
	}
	if _, e = net.DialTimeout("tcp", p.Addr(), 200*time.Millisecond); e == nil {
		t.Fatal("closed proxy accepted")
	}
}

func TestProxyRejectsInvalidTarget(t *testing.T) {
	if _, e := Listen("not-a-host-port"); e == nil {
		t.Fatal("invalid target")
	}
}
