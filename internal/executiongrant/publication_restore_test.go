package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestPublicationRestoreGrantsSeparateReadAndTerminalRelease(t *testing.T) {
	raw, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash, generation, operation := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	for _, scope := range []string{PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope} {
		g, err := s.SignPublicationRestore(scope, hash, "node", generation, operation, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyPublicationRestoreFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now); err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope, SnapshotCreateScope, SnapshotDeleteScope, PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope} {
			if other == scope {
				continue
			}
			if VerifyPublicationRestoreFor(s.PublicKey(), g, other, hash, "node", generation, operation, now) == nil {
				t.Fatal("cross-scope import authority", other)
			}
		}
		if VerifyFor(s.PublicKey(), g, hash, "node", generation, operation, now) == nil {
			t.Fatal("import authorized machine start")
		}
		for _, v := range [][4]string{{strings.Repeat("d", 64), "node", generation, operation}, {hash, "other", generation, operation}, {hash, "node", strings.Repeat("d", 64), operation}, {hash, "node", generation, strings.Repeat("d", 32)}} {
			if VerifyPublicationRestoreFor(s.PublicKey(), g, scope, v[0], v[1], v[2], v[3], now) == nil {
				t.Fatal("unbound import identity")
			}
		}
		if VerifyPublicationRestoreFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now.Add(MaxLifetime)) == nil {
			t.Fatal("expired import grant")
		}
		g.Payload.StopOperationID = operation
		if validPayload(g.Payload) {
			t.Fatal("mixed import/stop payload")
		}
	}
	start, err := s.Sign(hash, "node", generation, operation, now)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyPublicationRestoreFor(s.PublicKey(), start, PublicationRestoreBeginScope, hash, "node", generation, operation, now) == nil {
		t.Fatal("start authorized import")
	}
	if _, err := s.SignPublicationRestore(Scope, hash, "node", generation, operation, now); err == nil {
		t.Fatal("non-import signing scope")
	}
}
