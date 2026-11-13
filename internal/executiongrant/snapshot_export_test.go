package executiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotExportGrantsSeparateReadAndTerminalRelease(t *testing.T) {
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
	for _, scope := range []string{SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope} {
		g, err := s.SignSnapshotExport(scope, hash, "node", generation, operation, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifySnapshotExportFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now); err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope, SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope} {
			if other == scope {
				continue
			}
			if VerifySnapshotExportFor(s.PublicKey(), g, other, hash, "node", generation, operation, now) == nil {
				t.Fatal("cross-scope export authority", other)
			}
		}
		if VerifyFor(s.PublicKey(), g, hash, "node", generation, operation, now) == nil {
			t.Fatal("export authorized machine start")
		}
		for _, v := range [][4]string{{strings.Repeat("d", 64), "node", generation, operation}, {hash, "other", generation, operation}, {hash, "node", strings.Repeat("d", 64), operation}, {hash, "node", generation, strings.Repeat("d", 32)}} {
			if VerifySnapshotExportFor(s.PublicKey(), g, scope, v[0], v[1], v[2], v[3], now) == nil {
				t.Fatal("unbound export identity")
			}
		}
		if VerifySnapshotExportFor(s.PublicKey(), g, scope, hash, "node", generation, operation, now.Add(MaxLifetime)) == nil {
			t.Fatal("expired export grant")
		}
		g.Payload.StopOperationID = operation
		if validPayload(g.Payload) {
			t.Fatal("mixed export/stop payload")
		}
	}
	start, err := s.Sign(hash, "node", generation, operation, now)
	if err != nil {
		t.Fatal(err)
	}
	if VerifySnapshotExportFor(s.PublicKey(), start, SnapshotExportBeginScope, hash, "node", generation, operation, now) == nil {
		t.Fatal("start authorized export")
	}
	if _, err := s.SignSnapshotExport(Scope, hash, "node", generation, operation, now); err == nil {
		t.Fatal("non-export signing scope")
	}
}
