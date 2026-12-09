package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func rotationSigner(t *testing.T) *executiongrant.Signer {
	t.Helper()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestRetiredExecutionKeysAreBoundedVerificationOnly(t *testing.T) {
	current, old, older := rotationSigner(t), rotationSigner(t), rotationSigner(t)
	s, e := NewStoreWithExecutionKeys(nil, current, []string{older.PublicKey(), old.PublicKey()})
	if e != nil {
		t.Fatal(e)
	}
	keys := s.retainedGrantKeys()
	if len(keys) != 3 || keys[0] != current.PublicKey() {
		t.Fatal("current signer key must be tried first", keys)
	}
	var tried []string
	if !s.verifyRetainedGrant(func(k string) bool { tried = append(tried, k); return k == old.PublicKey() }) || tried[0] != current.PublicKey() {
		t.Fatal("retired key did not verify", tried)
	}
	if s.verifyRetainedGrant(func(string) bool { return false }) {
		t.Fatal("verification without a matching key")
	}
	if (&Store{}).verifyRetainedGrant(func(string) bool { return true }) {
		t.Fatal("unsigned store verified a retained grant")
	}
	for name, retired := range map[string][]string{
		"current":   {current.PublicKey()},
		"duplicate": {old.PublicKey(), old.PublicKey()},
		"padded":    {old.PublicKey() + "="},
		"short":     {strings.Repeat("A", 42)},
		"too_many":  {rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey()},
	} {
		if _, e = NewStoreWithExecutionKeys(nil, current, retired); !errors.Is(e, ErrInvalid) {
			t.Fatal(name, e)
		}
	}
	if _, e = NewStoreWithExecutionKeys(nil, nil, []string{old.PublicKey()}); !errors.Is(e, ErrInvalid) {
		t.Fatal("retired keys without a signer", e)
	}
	if s, e = NewStoreWithExecutionKeys(nil, nil, nil); e != nil || s.retainedGrantKeys() != nil {
		t.Fatal("unsigned store", e)
	}
}
