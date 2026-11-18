//go:build integration

package httpapi

import (
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/ratelimit"
)

// Existing integration suites drive thousands of requests from one loopback
// address and one node certificate (the authorization matrix, relay slot
// tests). They exercise authorization and pools, not request rates, so every
// Handler they build gets limits far above their load and a 100 % node relay
// share. Request-limit tests install newRequestLimiter with explicit limits.
func init() {
	unlimited := ratelimit.Rate{Burst: ratelimit.MaxBurst, PerSecond: ratelimit.MaxPerSecond}
	testRequestLimits = &config.RequestLimits{Client: unlimited, AuthenticatedClient: unlimited, User: unlimited, AnonymousGlobal: unlimited, AuthenticatedGlobal: unlimited, Node: unlimited, NodeRelayPercent: 100, LoginPageGlobal: unlimited, Preview: config.PreviewLimits{Client: unlimited, Session: unlimited, User: unlimited, AnonymousGlobal: unlimited, Global: unlimited}}
}
