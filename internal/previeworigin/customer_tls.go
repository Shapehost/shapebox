package previeworigin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"sync/atomic"
	"time"
)

// customerKeyPair is temporary input. A published snapshot retains only
// the parsed pair, never the caller's PEM buffers.
type customerKeyPair struct {
	certPEM, keyPEM []byte
	generation      int64
}

type customerEndpoint struct {
	project    string
	policy     Policy
	generation int64
	pair       tls.Certificate
}

type customerSnapshot struct {
	revision   uint64
	start, end time.Time
	byBase     map[string]customerEndpoint
}

// Internal listener for reviewed customer bases. One owner supplies the
// revision sequence and a current, fail-closed view of each binding. Set
// both callbacks before use. They must be safe for concurrent handshakes.
// This selects TLS material only. HTTP authority, route and session checks
// and draining existing connections remain the gateway's responsibility.
type customerTLS struct {
	now     func() time.Time
	current func(ctx context.Context, project, origin string, generation int64) bool
	active  atomic.Pointer[customerSnapshot]
}

func (s *customerSnapshot) valid(t time.Time) bool {
	return !t.Before(s.start) && t.Before(s.end)
}

// publish replaces the entire set only after every pair passes the same
// review. Concurrent updates must retry against the latest snapshot.
func (l *customerTLS) publish(ctx context.Context, revision uint64, sites customerSites, dashboard [][]byte, pairs map[string]customerKeyPair, dashboardRoots, roots *x509.CertPool, start, end time.Time) error {
	// Certificate validity is expressed in wall time.
	start, end = start.Round(0), end.Round(0)
	old := l.active.Load()
	if ctx.Err() != nil || revision == 0 || old != nil && revision <= old.revision || l.now == nil || l.current == nil ||
		len(pairs) == 0 || len(pairs) > 256 || len(pairs) != len(sites.byProject) {
		return ErrInvalid
	}
	next := &customerSnapshot{revision: revision, start: start, end: end, byBase: make(map[string]customerEndpoint, len(pairs))}
	chains := make(map[string][][]byte, len(pairs))
	for project, policy := range sites.byProject {
		input := pairs[project]
		if input.generation <= 0 || len(input.certPEM) > 65536 || len(input.keyPEM) > 65536 {
			return ErrInvalid
		}
		pair, err := tls.X509KeyPair(input.certPEM, input.keyPEM)
		if err != nil {
			return ErrInvalid
		}
		if _, exists := next.byBase[policy.hostname]; exists {
			return ErrInvalid
		}
		chains[project] = pair.Certificate
		next.byBase[policy.hostname] = customerEndpoint{project, policy, input.generation, pair}
	}
	if err := sites.checkCertificateWindow(dashboard, chains, dashboardRoots, roots, start, end); err != nil {
		return ErrInvalid
	}
	for _, ep := range next.byBase {
		if !l.bindingCurrent(ctx, ep) {
			return ErrInvalid
		}
	}
	if !next.valid(l.now()) || ctx.Err() != nil || !l.active.CompareAndSwap(old, next) {
		return ErrInvalid
	}
	return nil
}

func (l *customerTLS) bindingCurrent(ctx context.Context, ep customerEndpoint) bool {
	return ctx.Err() == nil && l.current(ctx, ep.project, ep.policy.base, ep.generation) && ctx.Err() == nil
}

// Disable tickets on both configurations so renewal and withdrawal cannot
// be bypassed by resumption. Never install a default certificate.
func (l *customerTLS) config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		return l.selectConfig(hello.Context(), hello.ServerName)
	}}
}

func (l *customerTLS) selectConfig(ctx context.Context, name string) (*tls.Config, error) {
	s := l.active.Load()
	if s == nil || !s.valid(l.now()) {
		return nil, ErrInvalid
	}

	_, base, ok := strings.Cut(name, ".")
	ep, found := s.byBase[base]
	if !ok || !found || !ep.policy.IsRouteHost(name) {
		return nil, ErrInvalid
	}
	// Capture only the revision and selected endpoint. An open connection
	// must not retain the old private keys of every other project.
	revision := s.revision
	check := func(host string) bool {
		if host != name || !l.bindingCurrent(ctx, ep) {
			return false
		}
		now := l.now()
		active := l.active.Load()
		return active != nil && active.revision == revision && active.valid(now) && ctx.Err() == nil
	}
	if !check(name) {
		return nil, ErrInvalid
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !check(h.ServerName) {
				return nil, ErrInvalid
			}
			return &ep.pair, nil
		},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.DidResume || !check(state.ServerName) {
				return ErrInvalid
			}
			return nil
		},
	}, nil
}
