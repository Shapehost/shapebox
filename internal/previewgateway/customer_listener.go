package previewgateway

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// CustomerListener takes ownership of raw only on success. Its context
// covers the publication lifetime. Expiry, cancellation or Close cuts off
// every accepted transport, including incomplete handshakes and upgraded
// connections that http.Server.Shutdown would leave behind. Serve it with
// http.Server.Serve and a bounded ReadHeaderTimeout.
func (g *Gateway) CustomerListener(ctx context.Context, raw net.Listener, material previeworigin.CustomerCertificates) (net.Listener, error) {
	if raw == nil || ctx == nil || ctx.Err() != nil {
		return nil, errUnavailable
	}
	cfg, err := g.CustomerTLSConfig(ctx, material)
	if err != nil || ctx.Err() != nil || g.ctx.Err() != nil || !time.Now().Before(material.End) {
		return nil, errUnavailable
	}
	return tls.NewListener(newPublicationListener(ctx, g.ctx, raw, material.End), cfg), nil
}

type publicationListener struct {
	net.Listener
	lifetime, gateway context.Context
	cancel            context.CancelFunc
	mu                sync.Mutex
	active            map[*publicationConn]struct{}
	once              sync.Once
	err               error
}

func newPublicationListener(ctx, gateway context.Context, raw net.Listener, end time.Time) *publicationListener {
	lifetime, cancel := context.WithDeadline(ctx, end)
	l := &publicationListener{Listener: raw, lifetime: lifetime, gateway: gateway, cancel: cancel, active: make(map[*publicationConn]struct{})}
	go func() {
		select {
		case <-lifetime.Done():
		case <-gateway.Done():
		}
		l.Close()
	}()
	return l
}

func (l *publicationListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c := &publicationConn{Conn: raw, owner: l}
	l.mu.Lock()
	end, _ := l.lifetime.Deadline()
	if l.active == nil || l.lifetime.Err() != nil || l.gateway.Err() != nil || !time.Now().Before(end) {
		l.mu.Unlock()
		raw.Close()
		return nil, net.ErrClosed
	}
	l.active[c] = struct{}{}
	l.mu.Unlock()
	return c, nil
}

func (l *publicationListener) Close() error {
	l.once.Do(func() {
		l.cancel()
		l.mu.Lock()
		active := l.active
		l.active = nil
		l.mu.Unlock()
		l.err = l.Listener.Close()
		for c := range active {
			c.Close()
		}
	})
	return l.err
}

// Track the raw transport below TLS. HTTP can change its own deadlines
// without extending the publication, even after a WebSocket upgrade.
type publicationConn struct {
	net.Conn
	owner *publicationListener
}

func (c *publicationConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.active, c)
	c.owner.mu.Unlock()
	return err
}
