package httpapi

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Client addresses key every address-based limit (general request buckets and
// the login/redeem throttles).
//
// Default (no trusted_proxies): the client is the direct TCP peer, and any
// forwarding header (X-Forwarded-For, Forwarded, X-Real-IP) is refused with
// 400 untrusted_forwarding, so a spoofed header can never select a bucket and
// a misconfigured proxy fails loudly instead of collapsing every user into the
// proxy's bucket.
//
// With trusted_proxies: only a direct peer inside an allowlisted prefix may
// send X-Forwarded-For. Its hops are read right to left (every header line,
// every comma-separated entry); trusted hops are skipped and the first
// untrusted hop is the client. Entries left of it were written by the client
// and are ignored. A malformed entry before that point, or more than
// maxForwardedHops trusted hops, is refused. Forwarded and X-Real-IP are not
// interpreted, even from a trusted peer. If every hop is trusted the leftmost
// one is used.
const maxForwardedHops = 16

type forwarding struct{ trusted []netip.Prefix }

func (f forwarding) isTrusted(a netip.Addr) bool {
	for _, p := range f.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	// Zones are local to the sender. Never discard arbitrary zone text
	// before deciding whether a forwarded hop belongs to a trusted prefix.
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

func peerAddr(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func hasForwardingHeaders(h http.Header) bool {
	return len(h.Values("X-Forwarded-For")) > 0 || len(h.Values("Forwarded")) > 0 || len(h.Values("X-Real-IP")) > 0
}

// client resolves the limit key for r; false means the request must be refused.
func (f forwarding) client(r *http.Request) (string, bool) {
	peer, ok := peerAddr(r.RemoteAddr)
	if !ok || !f.isTrusted(peer) {
		if hasForwardingHeaders(r.Header) {
			return "", false
		}
		if !ok {
			return "unparsed", true
		}
		return addrKey(peer), true
	}
	values := r.Header.Values("X-Forwarded-For")
	var leftmost netip.Addr
	hops := 0
	for i := len(values) - 1; i >= 0; i-- {
		line := values[i]
		for {
			cut := strings.LastIndexByte(line, ',')
			entry := line[cut+1:]
			hop, ok := parseHop(entry)
			if !ok {
				return "", false
			}
			if !f.isTrusted(hop) {
				return addrKey(hop), true
			}
			if hops++; hops > maxForwardedHops {
				return "", false
			}
			leftmost = hop
			if cut < 0 {
				break
			}
			line = line[:cut]
		}
	}
	if leftmost.IsValid() {
		return addrKey(leftmost), true
	}
	return addrKey(peer), true
}

func untrustedForwarding(w http.ResponseWriter) {
	failure(w, http.StatusBadRequest, "untrusted_forwarding")
}

type clientKeyContext struct{}

func withClientKey(r *http.Request, key string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), clientKeyContext{}, key))
}

// requestClient returns the client key resolved by ServeHTTP. Handlers reached
// without it (unit tests calling a handler directly) fall back to the TCP peer.
func requestClient(r *http.Request) string {
	if key, ok := r.Context().Value(clientKeyContext{}).(string); ok {
		return key
	}
	return clientKey(r.RemoteAddr)
}
