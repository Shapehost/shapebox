package serviceinstall

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRuntimeTrustRetiredKeysMatchCPBounds(t *testing.T) {
	key := func(b byte) string {
		return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string(rune(b)), 32)))
	}
	doc := func(retired ...string) []byte {
		s := `{"node_id":"node-a","public_key":"` + key('a') + `"`
		if retired != nil {
			s += `,"retired_public_keys":["` + strings.Join(retired, `","`) + `"]`
		}
		return []byte(s + `}`)
	}
	for _, ok := range [][]byte{doc(), doc(key('b')), doc(key('b'), key('c'), key('d'), key('e'))} {
		if e := validateRuntimeTrust(ok); e != nil {
			t.Fatal("valid trust refused", string(ok), e)
		}
	}
	for name, bad := range map[string][]byte{
		"five":          doc(key('b'), key('c'), key('d'), key('e'), key('f')),
		"duplicate":     doc(key('b'), key('b')),
		"current":       doc(key('a')),
		"padded":        doc(key('b') + "="),
		"short":         doc(base64.RawURLEncoding.EncodeToString([]byte("short"))),
		"unknown_field": []byte(`{"node_id":"node-a","public_key":"` + key('a') + `","next_public_key":"` + key('b') + `"}`),
	} {
		if validateRuntimeTrust(bad) == nil {
			t.Fatal("invalid retired keys accepted", name)
		}
	}
	if runtimeTrustMatchesExpected(doc(key('b')), "node-a") != nil {
		t.Fatal("retired keys broke node identity binding")
	}
}
