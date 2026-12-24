package previewgateway

import (
	"context"
	"crypto/tls"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

// One set per customer gateway, shared across certificate publications.
// TLS cannot identify a session yet. Keep this budget separate from HTTP
// so a handshake cannot spend the bootstrap request's tokens.
type handshakeLimits struct {
	mu      sync.Mutex
	clients *ratelimit.Keyed
	global  ratelimit.Bucket
	rate    ratelimit.Rate
	slots   chan struct{}
}

func newHandshakeLimits(limits config.PreviewLimits) *handshakeLimits {
	return &handshakeLimits{clients: ratelimit.NewKeyed(limits.Client, limitClientKeys), rate: limits.AnonymousGlobal, slots: make(chan struct{}, PreviewStreamCapacity)}
}

func (h *handshakeLimits) admit(ctx context.Context, remote string, now time.Time) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	key := clientKey(remote)
	h.mu.Lock()
	defer h.mu.Unlock()
	if ok, _ := h.clients.Take(key, now); !ok {
		return false
	}
	if ok, _ := h.global.Take(h.rate, now); !ok {
		return false
	}
	select {
	case h.slots <- struct{}{}:
		// ClientHelloInfo.Context is cancelled at handshake completion,
		// including on failure after certificate selection.
		context.AfterFunc(ctx, func() { <-h.slots })
		return ctx.Err() == nil
	default:
		return false
	}
}

// CustomerTLSConfig uses only this gateway's policy and reviewed store.
// The serving HTTP server must also bound the time to read a ClientHello
// and finish a handshake. Never add a default certificate to this config.
func (g *Gateway) CustomerTLSConfig(ctx context.Context, material previeworigin.CustomerCertificates) (*tls.Config, error) {
	if g == nil || g.ctx == nil || g.ctx.Err() != nil || g.handshakes == nil {
		return nil, errUnavailable
	}
	binding, ok := g.store.(*machines.CustomerPreview)
	if !ok {
		return nil, errUnavailable
	}
	cfg, err := binding.TLSConfig(ctx, g.policy, material)
	if err != nil || g.ctx.Err() != nil {
		return nil, errUnavailable
	}
	selectConfig := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if hello == nil || !g.policy.IsRouteHost(hello.ServerName) {
			return nil, ErrServerName
		}
		if g.ctx.Err() != nil || hello.Conn == nil || hello.Conn.RemoteAddr() == nil ||
			!g.handshakes.admit(hello.Context(), hello.Conn.RemoteAddr().String(), time.Now()) {
			return nil, errUnavailable
		}
		selected, err := selectConfig(hello)
		if err != nil || g.ctx.Err() != nil {
			return nil, errUnavailable
		}
		return bindHandshakeLifetime(g.ctx, selected)
	}
	return cfg, nil
}

// A handshake can outlive the gateway that selected its configuration.
// Recheck shutdown after each callback because both consult the operator.
func bindHandshakeLifetime(ctx context.Context, selected *tls.Config) (*tls.Config, error) {
	if ctx.Err() != nil || selected == nil || selected.GetCertificate == nil || selected.VerifyConnection == nil {
		return nil, errUnavailable
	}
	cfg := selected.Clone()
	get, verify := selected.GetCertificate, selected.VerifyConnection
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if ctx.Err() != nil {
			return nil, errUnavailable
		}
		cert, err := get(hello)
		if err != nil || ctx.Err() != nil {
			return nil, errUnavailable
		}
		return cert, nil
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if ctx.Err() != nil || verify(state) != nil || ctx.Err() != nil {
			return errUnavailable
		}
		return nil
	}
	return cfg, nil
}
