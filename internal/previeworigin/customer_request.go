package previeworigin

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
)

// customerConnection pins the publication before TLS starts. If it changes
// even during the handshake, the caller must establish a new connection.
type customerConnection struct {
	listener *customerTLS
	conn     *tls.Conn
	revision uint64
}

func (l *customerTLS) accept(raw net.Conn) (*customerConnection, error) {
	s := l.active.Load()
	if s == nil || !s.valid(l.now()) {
		return nil, ErrInvalid
	}
	return &customerConnection{l, tls.Server(raw, l.config()), s.revision}, nil
}

// checkRoute is a per-request precondition, not route authorization.
// Supply the exact HTTP authority and an independently authorized route
// record. Never derive the record or generation from request headers.
func (c *customerConnection) checkRoute(ctx context.Context, project, machine, key string, generation int64, authority string) error {
	state := c.conn.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 {
		return ErrInvalid
	}
	l := c.listener
	s := l.active.Load()
	if s == nil || s.revision != c.revision || !s.valid(l.now()) {
		return ErrInvalid
	}
	_, base, ok := strings.Cut(state.ServerName, ".")
	ep, found := s.byBase[base]
	if !ok || !found || ep.project != project || ep.generation != generation {
		return ErrInvalid
	}
	host, err := ep.policy.RequestHost(authority)
	if err != nil || host != state.ServerName {
		return ErrInvalid
	}
	expected, err := ep.policy.RouteHost(project, machine, key)
	if err != nil || expected != host || !l.bindingCurrent(ctx, ep) {
		return ErrInvalid
	}
	if !s.valid(l.now()) || l.active.Load() != s || ctx.Err() != nil {
		return ErrInvalid
	}
	return nil
}
