// Package faultnet is a bounded loopback TCP fault injector for resilience
// drills and tests. It forwards one listener to one fixed target and can
// sever every connection (refuse) or silently stop forwarding (blackhole) to
// model a database outage or a network partition without touching the real
// service, host firewall or routing table.
package faultnet

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Mode selects how the proxy treats traffic.
type Mode int

const (
	// Forward relays traffic normally.
	Forward Mode = iota
	// Refuse closes existing connections and immediately closes new ones,
	// like a stopped service or a host that answers with RST.
	Refuse
	// Blackhole accepts connections and reads but never forwards or answers,
	// like a partition that drops packets. Clients observe only their own
	// timeouts.
	Blackhole
)

// MaxConnections bounds concurrently tracked client connections.
const MaxConnections = 256

var ErrClosed = errors.New("faultnet proxy closed")

type Proxy struct {
	listener net.Listener
	target   string
	dial     time.Duration

	mu       sync.Mutex
	mode     Mode
	closed   bool
	conns    map[net.Conn]struct{}
	accepted int
	wg       sync.WaitGroup
}

// Listen starts a proxy on an ephemeral loopback port forwarding to target.
func Listen(target string) (*Proxy, error) {
	if _, _, e := net.SplitHostPort(target); e != nil {
		return nil, e
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	p := &Proxy{listener: l, target: target, dial: 5 * time.Second, conns: map[net.Conn]struct{}{}}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

// Addr is the loopback host:port clients should dial instead of the target.
func (p *Proxy) Addr() string { return p.listener.Addr().String() }

// Accepted reports how many client connections have been accepted.
func (p *Proxy) Accepted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepted
}

// Set changes the mode. Any change severs every tracked connection: no
// in-flight exchange completes after a fault begins, and sessions stalled in
// a blackhole are not silently resumed when it ends.
func (p *Proxy) Set(m Mode) {
	p.mu.Lock()
	changed := p.mode != m
	p.mode = m
	var sever []net.Conn
	if changed {
		for c := range p.conns {
			sever = append(sever, c)
		}
	}
	p.mu.Unlock()
	for _, c := range sever {
		c.Close()
	}
}

// Close stops the listener and severs all connections.
func (p *Proxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrClosed
	}
	p.closed = true
	var sever []net.Conn
	for c := range p.conns {
		sever = append(sever, c)
	}
	p.mu.Unlock()
	e := p.listener.Close()
	for _, c := range sever {
		c.Close()
	}
	p.wg.Wait()
	return e
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.conns) >= MaxConnections {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

func (p *Proxy) current() Mode {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, e := p.listener.Accept()
		if e != nil {
			return
		}
		p.mu.Lock()
		p.accepted++
		p.mu.Unlock()
		if !p.track(c) {
			c.Close()
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.untrack(c)
			p.handle(c)
		}()
	}
}

func (p *Proxy) handle(c net.Conn) {
	switch p.current() {
	case Refuse:
		return
	case Blackhole:
		// Drain without answering until the client gives up or the mode
		// changes (Set severs tracked connections).
		io.Copy(io.Discard, c)
		return
	}
	upstream, e := net.DialTimeout("tcp", p.target, p.dial)
	if e != nil {
		return
	}
	if !p.track(upstream) {
		upstream.Close()
		return
	}
	defer p.untrack(upstream)
	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, c); done <- struct{}{} }()
	go func() { io.Copy(c, upstream); done <- struct{}{} }()
	<-done
}
