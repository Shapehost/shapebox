package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestPublicationRestoreAbortGrantCannotImportOrStart(t *testing.T) {
	raw, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(raw)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	hash, gen, op := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 32)
	g, e := s.SignPublicationRestoreAbort(hash, "node", gen, op, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyPublicationRestoreAbortFor(s.PublicKey(), g, hash, "node", gen, op, now); e != nil {
		t.Fatal(e)
	}
	for _, scope := range []string{PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope} {
		if VerifyPublicationRestoreFor(s.PublicKey(), g, scope, hash, "node", gen, op, now) == nil {
			t.Fatal("abort authorized import")
		}
	}
	if VerifyFor(s.PublicKey(), g, hash, "node", gen, op, now) == nil {
		t.Fatal("abort authorized start")
	}
	for _, v := range [][4]string{{strings.Repeat("4", 64), "node", gen, op}, {hash, "other", gen, op}, {hash, "node", strings.Repeat("4", 64), op}, {hash, "node", gen, strings.Repeat("4", 32)}} {
		if VerifyPublicationRestoreAbortFor(s.PublicKey(), g, v[0], v[1], v[2], v[3], now) == nil {
			t.Fatal("unbound abort identity")
		}
	}
	if VerifyPublicationRestoreAbortFor(s.PublicKey(), g, hash, "node", gen, op, now.Add(MaxLifetime)) == nil {
		t.Fatal("expired abort")
	}
}
