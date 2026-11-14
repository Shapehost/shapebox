package migrations

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestCanonicalMigrationPlan(t *testing.T) {
	plan := migrationPlan()
	if int64(len(plan)) != Version {
		t.Fatal("incomplete canonical plan")
	}
	for i, m := range plan {
		if m.version != int64(i+1) || m.name == "" || fmt.Sprintf("%x", sha256.Sum256([]byte(m.sql))) != m.checksum {
			t.Fatalf("invalid migration %d", m.version)
		}
	}
	if plan[len(plan)-1].checksum != SHA256 {
		t.Fatal("latest checksum mismatch")
	}
}
