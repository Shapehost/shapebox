package config

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/ratelimit"
)

func TestRequestLimitsDefaultOverrideAndValidate(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	raw, _ := json.Marshal(base)
	if strings.Contains(string(raw), "request_limits") || strings.Contains(string(raw), "trusted_proxies") || base.Validate() != nil || base.RequestLimits() != DefaultRequestLimits() {
		t.Fatal("omitted limits must default safely")
	}
	if e := DefaultRequestLimits().Validate(); e != nil {
		t.Fatal(e)
	}
	ok := base
	ok.Limits = &RequestLimitsConfig{User: &RateConfig{Burst: 10, PerSecond: 0.5}, NodeRelayPercent: 100}
	got := ok.RequestLimits()
	if ok.Validate() != nil || got.User != (ratelimit.Rate{Burst: 10, PerSecond: 0.5}) || got.NodeRelayPercent != 100 || got.Client != DefaultRequestLimits().Client {
		t.Fatal("override", got)
	}
	for _, l := range []RequestLimitsConfig{
		{Client: &RateConfig{}},
		{User: &RateConfig{Burst: 10}},
		{Node: &RateConfig{Burst: 0, PerSecond: 1}},
		{AnonymousGlobal: &RateConfig{Burst: ratelimit.MaxBurst + 1, PerSecond: 1}},
		{AuthenticatedGlobal: &RateConfig{Burst: 1, PerSecond: -1}},
		{NodeRelayPercent: 101},
		{NodeRelayPercent: -1},
	} {
		bad := base
		v := l
		bad.Limits = &v
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", l)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if e := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"request_limits":{"client":{"burst":5,"per_second":1,"extra":1}}}`), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("unknown request limit field accepted")
	}
}

func TestTrustedProxiesAreExplicitCanonicalPrefixes(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	if p, e := base.TrustedProxies(); e != nil || len(p) != 0 {
		t.Fatal("default must trust no proxy", p, e)
	}
	ok := base
	ok.TrustedProxyCIDRs = []string{"10.0.0.0/24", "2001:db8::/64", "192.0.2.10/32"}
	p, e := ok.TrustedProxies()
	if e != nil || ok.Validate() != nil || len(p) != 3 || p[2] != netip.MustParsePrefix("192.0.2.10/32") {
		t.Fatal(p, e)
	}
	for _, bad := range [][]string{{"0.0.0.0/0"}, {"::/0"}, {"10.0.0.1/24"}, {"10.0.0.0"}, {"fe80::/64%en0"}, {"::ffff:10.0.0.0/120"}, {"10.0.0.0/8", "10.0.0.0/8"}, {"garbage"}} {
		c := base
		c.TrustedProxyCIDRs = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	many := base
	for i := 0; i <= MaxTrustedProxies; i++ {
		many.TrustedProxyCIDRs = append(many.TrustedProxyCIDRs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String())
	}
	if many.Validate() == nil {
		t.Fatal("unbounded proxy list accepted")
	}
}

// The login page ceiling and every preview gateway limit default safely, can
// be overridden field by field, cannot be disabled and reject unknown fields.
func TestLoginPageAndPreviewLimitsDefaultOverrideAndValidate(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	d := DefaultRequestLimits()
	if d.Preview.Validate() != nil || d.LoginPageGlobal.Validate() != nil || base.RequestLimits().Preview != d.Preview {
		t.Fatal("defaults")
	}
	ok := base
	ok.Limits = &RequestLimitsConfig{LoginPageGlobal: &RateConfig{Burst: 50, PerSecond: 5}, Preview: &PreviewLimitsConfig{Session: &RateConfig{Burst: 7, PerSecond: 0.5}}}
	got := ok.RequestLimits()
	if ok.Validate() != nil || got.LoginPageGlobal != (ratelimit.Rate{Burst: 50, PerSecond: 5}) || got.Preview.Session != (ratelimit.Rate{Burst: 7, PerSecond: 0.5}) || got.Preview.Client != d.Preview.Client || got.Preview.Global != d.Preview.Global || got.AnonymousGlobal != d.AnonymousGlobal {
		t.Fatal("override", got)
	}
	for _, l := range []RequestLimitsConfig{
		{LoginPageGlobal: &RateConfig{}},
		{LoginPageGlobal: &RateConfig{Burst: 1, PerSecond: 0}},
		{Preview: &PreviewLimitsConfig{Client: &RateConfig{}}},
		{Preview: &PreviewLimitsConfig{Session: &RateConfig{Burst: 10}}},
		{Preview: &PreviewLimitsConfig{User: &RateConfig{Burst: 0, PerSecond: 1}}},
		{Preview: &PreviewLimitsConfig{AnonymousGlobal: &RateConfig{Burst: ratelimit.MaxBurst + 1, PerSecond: 1}}},
		{Preview: &PreviewLimitsConfig{Global: &RateConfig{Burst: 1, PerSecond: -1}}},
	} {
		bad := base
		v := l
		bad.Limits = &v
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", l)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if e := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"request_limits":{"preview":{"session":{"burst":5,"per_second":1},"disabled":true}}}`), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("unknown preview limit field accepted")
	}
}

// The shared per-user budgets default safely, can be overridden field by
// field, cannot be disabled and reject unknown fields.
func TestSharedLimitsDefaultOverrideAndValidate(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	d := DefaultRequestLimits()
	if d.Shared.Validate() != nil || base.RequestLimits().Shared != d.Shared || d.Shared.TicketIssue != (ratelimit.Rate{Burst: 60, PerSecond: 1}) || d.Shared.ProjectMutation != (ratelimit.Rate{Burst: 30, PerSecond: 0.5}) {
		t.Fatal("defaults", d.Shared)
	}
	ok := base
	ok.Limits = &RequestLimitsConfig{Shared: &SharedLimitsConfig{ProjectMutation: &RateConfig{Burst: 5, PerSecond: 0.25}}}
	slow := base
	slow.Limits = &RequestLimitsConfig{Shared: &SharedLimitsConfig{ProjectMutation: &RateConfig{Burst: 1, PerSecond: 1.0 / (365 * 86400)}}}
	if slow.Validate() != nil {
		t.Fatal("one mutation a year rejected")
	}
	got := ok.RequestLimits()
	if ok.Validate() != nil || got.Shared.ProjectMutation != (ratelimit.Rate{Burst: 5, PerSecond: 0.25}) || got.Shared.TicketIssue != d.Shared.TicketIssue {
		t.Fatal("override", got.Shared)
	}
	for _, l := range []SharedLimitsConfig{
		{TicketIssue: &RateConfig{}},
		{TicketIssue: &RateConfig{Burst: 1, PerSecond: 0}},
		{ProjectMutation: &RateConfig{Burst: 0, PerSecond: 1}},
		{ProjectMutation: &RateConfig{Burst: ratelimit.MaxBurst + 1, PerSecond: 1}},
		// Refill slower than 366 days would overflow the database interval;
		// the fail-open project_mutation class would then never be charged.
		{ProjectMutation: &RateConfig{Burst: 2, PerSecond: 1e-13}},
		{TicketIssue: &RateConfig{Burst: 32, PerSecond: 1e-6}},
	} {
		bad := base
		v := l
		bad.Limits = &RequestLimitsConfig{Shared: &v}
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", l)
		}
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if e := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"request_limits":{"shared":{"login":{"burst":5,"per_second":1}}}}`), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("unknown shared limit field accepted")
	}
}
