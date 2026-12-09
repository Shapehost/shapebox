package config

import (
	"errors"
	"net/netip"

	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/internal/sharedlimit"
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
	// LoginPageGlobal is the process-wide ceiling for unrecognized requests
	// to the login page, its static assets and the two database-free login
	// probes (GET /v1/oidc/config, cookieless GET /v1/session). It is separate
	// from AnonymousGlobal, so a flood of database-backed anonymous requests
	// cannot keep a browser from loading the login form.
	LoginPageGlobal *RateConfig `json:"login_page_global,omitempty"`
	// Preview bounds the preview gateway listener.
	Preview *PreviewLimitsConfig `json:"preview,omitempty"`
	// Shared tunes the budgets enforced across every control-plane process
	// (PostgreSQL, internal/sharedlimit).
	Shared *SharedLimitsConfig `json:"shared,omitempty"`
}

// SharedLimitsConfig tunes the per-user budgets that every control-plane
// process charges together in PostgreSQL. The credential budgets (login and
// password attempts per address and per account, node redeem per address) are
// fixed. Every field is optional and defaults to
// DefaultRequestLimits().Shared.
type SharedLimitsConfig struct {
	// TicketIssue bounds one user issuing node enrollment and certificate
	// recovery tickets and preview, desktop, terminal and file-transfer
	// tickets.
	TicketIssue *RateConfig `json:"ticket_issue,omitempty"`
	// ProjectMutation bounds one user creating, starting, waking, suspending
	// or resuming machines, creating or restoring snapshots and creating or
	// restoring publications.
	ProjectMutation *RateConfig `json:"project_mutation,omitempty"`
}

// SharedLimits are the resolved shared per-user budgets.
type SharedLimits struct {
	TicketIssue, ProjectMutation ratelimit.Rate
}

func (l SharedLimits) Validate() error {
	if sharedlimit.ValidRate(l.TicketIssue) != nil || sharedlimit.ValidRate(l.ProjectMutation) != nil {
		return errors.New("request_limits.shared: every rate needs an integer burst in 1..1000000, 0 < per_second <= 1000000 and burst / per_second of at most 366 days")
	}
	return nil
}

// PreviewLimitsConfig tunes request-rate limits of the preview gateway. Every
// field is optional and defaults to DefaultRequestLimits().Preview.
type PreviewLimitsConfig struct {
	// Client bounds one client address (IPv4 address or IPv6 /64). Requests
	// with and without a recognized preview session use separate sets.
	Client *RateConfig `json:"client,omitempty"`
	// Session bounds one recognized preview browser session (cookie).
	Session *RateConfig `json:"session,omitempty"`
	// User bounds every preview session of one dashboard user.
	User *RateConfig `json:"user,omitempty"`
	// AnonymousGlobal is the ceiling for requests without a recognized
	// preview session (bootstrap, forged or unknown cookies); Global is the
	// ceiling for recognized sessions.
	AnonymousGlobal *RateConfig `json:"anonymous_global,omitempty"`
	Global          *RateConfig `json:"global,omitempty"`
}

// PreviewLimits are the resolved preview gateway request limits.
type PreviewLimits struct {
	Client, Session, User, AnonymousGlobal, Global ratelimit.Rate
}

func (l PreviewLimits) Validate() error {
	for _, r := range []ratelimit.Rate{l.Client, l.Session, l.User, l.AnonymousGlobal, l.Global} {
		if r.Validate() != nil {
			return errors.New("request_limits.preview: every rate needs an integer burst in 1..1000000 and 0 < per_second <= 1000000")
		}
	}
	return nil
}

// RequestLimits are the resolved general request limits.
type RequestLimits struct {
	Client, AuthenticatedClient, User, AnonymousGlobal, AuthenticatedGlobal, Node ratelimit.Rate
	NodeRelayPercent                                                              int
	LoginPageGlobal                                                               ratelimit.Rate
	Preview                                                                       PreviewLimits
	Shared                                                                        SharedLimits
}

// DefaultRequestLimits are sized so the shipped browser UI (page load, polling
// every two seconds, several tabs) and the node agent's one-second loops stay
// well inside their buckets, while one address or one user cannot take more
// than a small fraction of the global ceilings. They are planning defaults
// backed by local measurements only (docs/operator/request-limits.md).
func DefaultRequestLimits() RequestLimits {
	return RequestLimits{
		// Client covers one whole login page load (about 70 requests, see
		// TestLoginPageAssetsCoverTheWholePageWithoutDatabase) plus probes.
		Client:              ratelimit.Rate{Burst: 120, PerSecond: 20},
		AuthenticatedClient: ratelimit.Rate{Burst: 240, PerSecond: 80},
		User:                ratelimit.Rate{Burst: 120, PerSecond: 40},
		AnonymousGlobal:     ratelimit.Rate{Burst: 400, PerSecond: 200},
		AuthenticatedGlobal: ratelimit.Rate{Burst: 2000, PerSecond: 1000},
		Node:                ratelimit.Rate{Burst: 200, PerSecond: 50},
		NodeRelayPercent:    50,
		// One login page load is about 70 requests (page, styles, scripts
		// and their module imports), all served from memory.
		LoginPageGlobal: ratelimit.Rate{Burst: 400, PerSecond: 200},
		// Every proxied preview request opens one node relay stream and runs
		// several authority queries; the stream pool (32 slots) bounds
		// concurrency, these bound the request rate.
		Preview: PreviewLimits{
			Client:          ratelimit.Rate{Burst: 200, PerSecond: 50},
			Session:         ratelimit.Rate{Burst: 200, PerSecond: 50},
			User:            ratelimit.Rate{Burst: 400, PerSecond: 100},
			AnonymousGlobal: ratelimit.Rate{Burst: 100, PerSecond: 50},
			Global:          ratelimit.Rate{Burst: 1000, PerSecond: 250},
		},
		// Charged in PostgreSQL across every process, after the in-process
		// limits; a user doing interactive work issues a ticket per terminal,
		// desktop, preview or file-transfer attach and a project mutation per
		// lifecycle click.
		Shared: SharedLimits{
			TicketIssue:     ratelimit.Rate{Burst: 60, PerSecond: 1},
			ProjectMutation: ratelimit.Rate{Burst: 30, PerSecond: 0.5},
		},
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
	set(&l.LoginPageGlobal, c.Limits.LoginPageGlobal)
	if p := c.Limits.Preview; p != nil {
		set(&l.Preview.Client, p.Client)
		set(&l.Preview.Session, p.Session)
		set(&l.Preview.User, p.User)
		set(&l.Preview.AnonymousGlobal, p.AnonymousGlobal)
		set(&l.Preview.Global, p.Global)
	}
	if sh := c.Limits.Shared; sh != nil {
		set(&l.Shared.TicketIssue, sh.TicketIssue)
		set(&l.Shared.ProjectMutation, sh.ProjectMutation)
	}
	if c.Limits.NodeRelayPercent != 0 {
		l.NodeRelayPercent = c.Limits.NodeRelayPercent
	}
	return l
}

func (l RequestLimits) Validate() error {
	for _, r := range []ratelimit.Rate{l.Client, l.AuthenticatedClient, l.User, l.AnonymousGlobal, l.AuthenticatedGlobal, l.Node, l.LoginPageGlobal} {
		if r.Validate() != nil {
			return errors.New("request_limits: every rate needs an integer burst in 1..1000000 and 0 < per_second <= 1000000")
		}
	}
	if l.NodeRelayPercent < 1 || l.NodeRelayPercent > 100 {
		return errors.New("request_limits: node_relay_percent must be in 1..100")
	}
	if err := l.Preview.Validate(); err != nil {
		return err
	}
	return l.Shared.Validate()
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
