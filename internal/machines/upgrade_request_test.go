package machines

import (
	"errors"
	"strings"
	"testing"
)

func TestUpgradeIssueRequestDigest(t *testing.T) {
	base := upgradeIssueRequest{
		NodeID: strings.Repeat("a", 32), InstallSHA256: strings.Repeat("b", 64),
		GenerationSHA256: strings.Repeat("c", 64), ManifestSHA256: strings.Repeat("d", 64),
		PolicyID: strings.Repeat("e", 32), ValiditySeconds: 1800,
	}
	// Independent SHA-256 of compact JSON with version 1 and class ii.
	const want = "fc14a15fe9712d2978bf553d22220e9e599b64de1567baddbc66ee1a5cf01155"
	if got, err := base.digest(); err != nil || got != want {
		t.Fatalf("canonical digest = %q, %v", got, err)
	}

	seen := map[string]bool{want: true}
	for _, tc := range []struct {
		name  string
		field func(*upgradeIssueRequest) *string
		size  int
	}{
		{"node", func(r *upgradeIssueRequest) *string { return &r.NodeID }, 32},
		{"installation", func(r *upgradeIssueRequest) *string { return &r.InstallSHA256 }, 64},
		{"generation", func(r *upgradeIssueRequest) *string { return &r.GenerationSHA256 }, 64},
		{"manifest", func(r *upgradeIssueRequest) *string { return &r.ManifestSHA256 }, 64},
		{"policy", func(r *upgradeIssueRequest) *string { return &r.PolicyID }, 32},
	} {
		r := base
		field := tc.field(&r)
		*field = strings.Repeat("f", tc.size)
		got, err := r.digest()
		if err != nil || seen[got] || !commandHash.MatchString(got) {
			t.Fatalf("changed %s digest = %q, %v", tc.name, got, err)
		}
		seen[got] = true
		for _, invalid := range []string{"", (*field)[1:], *field + "0", strings.ToUpper(*field), strings.Repeat("g", tc.size)} {
			*field = invalid
			if got, err := r.digest(); got != "" || !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid %s %q returned %q, %v", tc.name, invalid, got, err)
			}
		}
	}
	for _, seconds := range []int{-1, 0, 1, 1799, 1801} {
		r := base
		r.ValiditySeconds = seconds
		got, err := r.digest()
		if seconds == 1 || seconds == 1799 {
			if err != nil || seen[got] || !commandHash.MatchString(got) {
				t.Fatalf("validity %d digest = %q, %v", seconds, got, err)
			}
			seen[got] = true
		} else if got != "" || !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid validity %d returned %q, %v", seconds, got, err)
		}
	}
}
