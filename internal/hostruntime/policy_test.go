package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The policy observer receives exactly the helper digest of the generation
// its result is recorded in, and only after that generation was observed.
func TestPolicyGenerationPassesTheGenerationsHelperDigest(t *testing.T) {
	helper := strings.Repeat("c0", 32)
	digest := strings.Repeat("d1", 32)
	host := func(h string, err error) func(context.Context, Profile) (HostGeneration, error) {
		return func(context.Context, Profile) (HostGeneration, error) {
			return HostGeneration{HelperSHA256: h, BootID: "boot"}, err
		}
	}
	var seen []string
	observe := func(_ context.Context, h string) (string, error) {
		seen = append(seen, h)
		return digest, nil
	}
	g, err := policyGenerationFrom(host(helper, nil), observe)(context.Background(), Profile{})
	if err != nil || g.PreflightPolicySHA256 != digest || g.HelperSHA256 != helper || g.BootID != "boot" || len(seen) != 1 || seen[0] != helper {
		t.Fatal("observer not bound to the generation's helper", g, err, seen)
	}
	hostFailure := errors.New("host")
	for name, tc := range map[string]struct {
		host    func(context.Context, Profile) (HostGeneration, error)
		observe PolicyObserver
		want    error
	}{
		"host observation fails":       {host(helper, hostFailure), observe, hostFailure},
		"missing helper digest":        {host("", nil), observe, nil},
		"uppercase helper digest":      {host(strings.ToUpper(helper), nil), observe, nil},
		"short helper digest":          {host(helper[:62], nil), observe, nil},
		"policy observer fails":        {host(helper, nil), func(context.Context, string) (string, error) { return digest, hostFailure }, hostFailure},
		"policy digest is not hex":     {host(helper, nil), func(context.Context, string) (string, error) { return strings.Repeat("G", 64), nil }, nil},
		"policy digest is empty":       {host(helper, nil), func(context.Context, string) (string, error) { return "", nil }, nil},
		"policy digest is a v1 prefix": {host(helper, nil), func(context.Context, string) (string, error) { return digest[:63], nil }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			seen = nil
			g, err := policyGenerationFrom(tc.host, tc.observe)(context.Background(), Profile{})
			if err == nil || g.PreflightPolicySHA256 != "" || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatal("accepted", g, err)
			}
			if strings.Contains(name, "helper digest") || strings.HasPrefix(name, "host") {
				if len(seen) != 0 {
					t.Fatal("policy observed without a valid generation helper", seen)
				}
			}
		})
	}
}
