package cprecovery

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedBackupEvidence(t *testing.T) {
	for _, tc := range []struct{ name, file, from, to string }{
		{"duplicate source", manifestFile, `"schema":`, `"schema":"other","schema":`},
		{"case alias", manifestFile, `"schema":`, `"Schema":`},
		{"invalid encoding", manifestFile, "original.example", "original.\xff"},
		{"table count", manifestFile, `"tables": 1`, `"tables": 2`},
		{"sequence count", manifestFile, `"sequences": 0`, `"sequences": 1`},
		{"row count", inventoryFile, `"rows": 1`, `"rows": 2`},
		{"escaped duplicate", inventoryFile, `"rows":`, `"r\u006fws":0,"rows":`},
		{"duplicate version", artifactsFile, `"version":`, `"version":2,"version":`},
		{"exclusions", artifactsFile, `"excluded_by_state": {}`, `"excluded_by_state": {"pending":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := sealedBackup(t, "https://original.example", KeyIdentity{}, nil)
			path := filepath.Join(dir, tc.file)
			raw, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(raw), tc.from) {
				t.Fatalf("missing fixture field %q: %v", tc.from, err)
			}
			writeOver(t, path, []byte(strings.Replace(string(raw), tc.from, tc.to, 1)))
			if tc.file != manifestFile {
				resealManifest(t, dir, ArtifactSummary{})
			}
			manifest, err := os.ReadFile(filepath.Join(dir, manifestFile))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = VerifyBackupPinned(dir, sha256Hex(manifest)); !errors.Is(err, ErrRefused) {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}
}

func TestInventorySummaryBounds(t *testing.T) {
	for _, n := range []int64{-1, 1} {
		inv := Inventory{Tables: []TableDigest{{Rows: math.MaxInt64}, {Rows: n}}}
		if _, ok := inv.summary(); ok {
			t.Fatalf("accepted invalid row counts with second count %d", n)
		}
	}
}
