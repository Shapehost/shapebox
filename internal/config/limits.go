package config

import (
	"errors"
	"net/netip"

	"github.com/ccycv/agents-cloud/internal/ratelimit"
)

// RateConfig is one token bucket: burst requests, refilled at per_second.
type RateConfig struct {
	Burst     int     `json:"burst"`
	PerSecond float64 `json:"per_second"`
}

// RequestLimitsConfig tunes general request rate limiting. Every field is
// optional; an omitted field keeps its RequestLimits default. Limits cannot be
// disabled, only raised up to the ratelimit maxima.
type RequestLimitsConfig struct {
	// Client bounds requests from one client address (IPv4 address or IPv6
	// /64) that carry no recognized session.
	Client *RateConfig `json:"client,omitempty"`
	// AuthenticatedClient bounds recognized-session requests from one address.
	AuthenticatedClient *RateConfig `json:"authenticated_client,omitempty"`
	// User bounds one authenticated user across all sessions and addresses.
	User *RateConfig `json:"user,omitempty"`
	// AnonymousGlobal and AuthenticatedGlobal are process-wide ceilings for
	// the two request classes.
	AnonymousGlobal     *RateConfig `json:"anonymous_global,omitempty"`
	AuthenticatedGlobal *RateConfig `json:"authenticated_global,omitempty"`
	// Node bounds one enrolled node (CA-verified certificate identity) on node
	// mTLS API and relay routes.
	Node *RateConfig `json:"node,omitempty"`
	// NodeRelayPercent is the share of each node relay control/data pool one
	// node may hold, in percent (1..100).
	NodeRelayPercent int `json:"node_relay_percent,omitempty"`
}

// RequestLimits are the resolved general request limits.
type RequestLimits struct {
	Client, AuthenticatedClient, User, AnonymousGlobal, AuthenticatedGlobal, Node ratelimit.Rate
	NodeRelayPercent                                                              int
}

// DefaultRequestLimits are sized so the shipped browser UI (page load, polling
// every two seconds, several tabs) and the node agent's one-second loops stay
// well inside their buckets, while one address or one user cannot take more
// than a small fraction of the global ceilings. They are planning defaults
// backed by local measurements only (docs/operator/request-limits.md).
func DefaultRequestLimits() RequestLimits {
	return RequestLimits{
		Client:              ratelimit.Rate{Burst: 60, PerSecond: 20},
		AuthenticatedClient: ratelimit.Rate{Burst: 240, PerSecond: 80},
		User:                ratelimit.Rate{Burst: 120, PerSecond: 40},
		AnonymousGlobal:     ratelimit.Rate{Burst: 400, PerSecond: 200},
		AuthenticatedGlobal: ratelimit.Rate{Burst: 2000, PerSecond: 1000},
		Node:                ratelimit.Rate{Burst: 200, PerSecond: 50},
		NodeRelayPercent:    50,
	}
}

// RequestLimits returns the configured limits with defaults for omitted fields.
func (c Config) RequestLimits() RequestLimits {
	l := DefaultRequestLimits()
	if c.Limits == nil {
		return l
	}
	set := func(dst *ratelimit.Rate, src *RateConfig) {
		if src != nil {
			*dst = ratelimit.Rate{Burst: float64(src.Burst), PerSecond: src.PerSecond}
		}
	}
	set(&l.Client, c.Limits.Client)
	set(&l.AuthenticatedClient, c.Limits.AuthenticatedClient)
	set(&l.User, c.Limits.User)
	set(&l.AnonymousGlobal, c.Limits.AnonymousGlobal)
	set(&l.AuthenticatedGlobal, c.Limits.AuthenticatedGlobal)
	set(&l.Node, c.Limits.Node)
	if c.Limits.NodeRelayPercent != 0 {
		l.NodeRelayPercent = c.Limits.NodeRelayPercent
	}
	return l
}

func (l RequestLimits) Validate() error {
	for _, r := range []ratelimit.Rate{l.Client, l.AuthenticatedClient, l.User, l.AnonymousGlobal, l.AuthenticatedGlobal, l.Node} {
		if r.Validate() != nil {
			return errors.New("request_limits: every rate needs an integer burst in 1..1000000 and 0 < per_second <= 1000000")
		}
	}
	if l.NodeRelayPercent < 1 || l.NodeRelayPercent > 100 {
		return errors.New("request_limits: node_relay_percent must be in 1..100")
	}
	return nil
}

// MaxTrustedProxies bounds the proxy allowlist.
const MaxTrustedProxies = 64

// TrustedProxies returns the parsed proxy allowlist. Only a direct TCP peer
// inside one of these prefixes may supply X-Forwarded-For; an empty list (the
// default) keys every limit by the direct TCP peer and refuses forwarding
// headers.
func (c Config) TrustedProxies() ([]netip.Prefix, error) {
	if len(c.TrustedProxyCIDRs) > MaxTrustedProxies {
		return nil, errors.New("trusted_proxies allows at most 64 prefixes")
	}
	out := make([]netip.Prefix, 0, len(c.TrustedProxyCIDRs))
	seen := map[netip.Prefix]bool{}
	for _, s := range c.TrustedProxyCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 || seen[p] {
			return nil, errors.New("trusted_proxies entries must be distinct canonical CIDR prefixes (no zone, no IPv4-mapped form, host bits clear, not /0)")
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

func (c Config) validateLimits() error {
	if err := c.RequestLimits().Validate(); err != nil {
		return err
	}
	_, err := c.TrustedProxies()
	return err
}
