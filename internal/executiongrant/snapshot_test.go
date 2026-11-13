package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotGrantsBindActionAndExactCommand(t *testing.T) {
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
	for _, scope := range []string{SnapshotCreateScope, SnapshotDeleteScope} {
		g, err := s.SignSnapshot(scope, hash, "node", generation, operation, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifySnapshotFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now); err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope, SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope} {
			if other == scope {
				continue
			}
			if VerifySnapshotFor(s.PublicKey(), g, other, hash, "node", generation, operation, now) == nil {
				t.Fatal("cross-scope snapshot authority", other)
			}
		}
		if VerifyFor(s.PublicKey(), g, hash, "node", generation, operation, now) == nil {
			t.Fatal("snapshot authorized machine start")
		}
		for _, v := range [][4]string{{strings.Repeat("d", 64), "node", generation, operation}, {hash, "other", generation, operation}, {hash, "node", strings.Repeat("d", 64), operation}, {hash, "node", generation, strings.Repeat("d", 32)}} {
			if VerifySnapshotFor(s.PublicKey(), g, scope, v[0], v[1], v[2], v[3], now) == nil {
				t.Fatal("unbound snapshot identity")
			}
		}
		if VerifySnapshotFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now.Add(MaxLifetime)) == nil {
			t.Fatal("expired snapshot grant")
		}
		g.Payload.StopOperationID = operation
		if validPayload(g.Payload) {
			t.Fatal("mixed snapshot/stop payload")
		}
	}
	start, err := s.Sign(hash, "node", generation, operation, now)
	if err != nil {
		t.Fatal(err)
	}
	if VerifySnapshotFor(s.PublicKey(), start, SnapshotCreateScope, hash, "node", generation, operation, now) == nil {
		t.Fatal("start authorized snapshot")
	}
	if _, err := s.SignSnapshot(Scope, hash, "node", generation, operation, now); err == nil {
		t.Fatal("non-snapshot signing scope")
	}
}
