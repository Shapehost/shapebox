package cprecovery

import (
	"errors"
	"testing"
)

func TestDistinctRecoveryOrigins(t *testing.T) {
	for _, tc := range []struct {
		source, target string
		distinct       bool
	}{
		{"https://original.example", "https://ORIGINAL.example.:00443", false},
		{"https://bücher.example", "https://xn--bcher-kva.example", false},
		{"https://[2001:0db8:0:0::1]:443", "https://[2001:db8::1]", false},
		{"https://[::ffff:192.0.2.1]", "https://192.0.2.1", false},
		{"http://127.0.0.1:080", "http://127.0.0.1", false},
		{"https://original.example", "https://original.example:8443", true},
		{"https://original.example", "https://restored.example", true},
		{"https://[2001:db8::1]", "https://[2001:db8::2]", true},
		{"https://127.0.0.1:443", "http://127.0.0.1:443", true},
	} {
		if distinctRecoveryOrigins(tc.source, tc.target) != tc.distinct || distinctRecoveryOrigins(tc.target, tc.source) != tc.distinct {
			t.Errorf("unexpected separation for %q and %q", tc.source, tc.target)
		}
	}
	for _, bad := range []string{
		"", "https://", "ftp://original.example", "https://user@original.example",
		"https://original.example/", "https://original.example?", "https://original.example#",
		"https://original.example:", "https://original.example:0", "https://original.example:65536",
		"https://original..example", "https://original.example..", "https://[fe80::1%25eth0]",
		"https://127.1", "https://0177.0.0.1", "https://0x7f000001",
	} {
		const good = "https://restored.example"
		if distinctRecoveryOrigins(bad, good) || distinctRecoveryOrigins(good, bad) {
			t.Errorf("accepted ambiguous or malformed origin %q", bad)
		}
	}
}

func TestFencedReceiptOriginSeparation(t *testing.T) {
	cfg, _, keys := sourceKeys(t)
	_, target, err := freshAuthority(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		source, target string
	}{
		{"https://original.example", "https://Original.Example.:0443"},
		{"https://[2001:db8::1]:8443", "https://[2001:db8:0::1]:08443"},
	} {
		r := v2Receipt(target, keys, SourceExecutionKeyRetained)
		r.SourceOrigin, r.TargetOrigin = tc.source, tc.target
		cfg.ExternalOrigin = tc.target
		cfg.RecoveryReceiptFile = writeReceipt(t, r)
		if _, err := LoadConfiguredReceipt(cfg); !errors.Is(err, errStartup) {
			t.Errorf("accepted equivalent fenced target %q: %v", tc.target, err)
		}
		r.SourceOrigin = "https://other.example"
		cfg.RecoveryReceiptFile = writeReceipt(t, r)
		if _, err := LoadConfiguredReceipt(cfg); err != nil {
			t.Errorf("refused distinct target %q: %v", tc.target, err)
		}
	}
}
