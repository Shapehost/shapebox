package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestRebootPreparationGrantCannotMutateOrExtendOtherScopes(t *testing.T) {
	key, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash, generation, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	g, e := s.SignRebootPreparation(hash, "node", generation, op, now, now.Add(120*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if VerifyRebootPreparationFor(s.PublicKey(), g, hash, "node", generation, op, now.Add(35*time.Second)) != nil {
		t.Fatal("read-only grant expired with mutation window")
	}
	for _, scope := range []string{RebootRetirementScope, RebootPreparedRetirementScope, CheckpointSuspendScope} {
		if VerifyCheckpointFor(s.PublicKey(), g, scope, hash, "node", generation, op, now) == nil {
			t.Fatal("preparation accepted as mutation")
		}
		if _, e = s.SignCheckpoint(scope, hash, "node", generation, op, now, now.Add(31*time.Second)); e == nil {
			t.Fatal("mutation lifetime enlarged")
		}
	}
	if _, e = s.SignRebootPreparation(hash, "node", generation, op, now, now.Add(121*time.Second)); e == nil {
		t.Fatal("unbounded preparation")
	}
	if VerifyRebootPreparationFor(s.PublicKey(), g, hash, "node", generation, op, g.Payload.ExpiresAt) == nil {
		t.Fatal("expired preparation")
	}
}
