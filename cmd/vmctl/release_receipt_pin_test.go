package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/release"
)

// Receipt digests measured at the REL-05 A0 commit, before compat.json version 2 and
// --min-security-epoch existed (docs/design/release-anti-rollback.md §5). A format-1
// release without compat.json and one with a version-1 record must keep producing
// exactly these receipt bytes.
const (
	pinnedReceiptNoCompatSHA256 = "3860a19484a6dc5a55638157a56727866b61c4ed33bcd230fe13f78f442d0de9"
	pinnedReceiptCompatV1SHA256 = "e9df99cbf491bd71e5449e140ff0a3d3de7a6b4c311c86af9cc9b425d117c8dc"
)

func pinnedReceipt(t *testing.T, files []receiptFile, extra ...string) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	args, _ := signedReceiptReleaseKey(t, files, 1, key)
	var out bytes.Buffer
	if e := releaseCommand(append(args, extra...), &out); e != nil {
		t.Fatal(e)
	}
	return out.Bytes()
}

func compatV1Record(t *testing.T) []byte {
	t.Helper()
	record, e := release.CanonicalCompat(release.Compat{Version: 1, Release: "v1.2.3", SourceCommit: strings.Repeat("a", 40), CPMinSchemaVersion: 75, NodeRollbackFloor: "v1.2.0", PreflightDigestVersion: 2, SnapshotFormat: "fc-1.16", TransitionFrom: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	return record
}

func TestReleaseReceiptBytesPinnedBeforeSecurityEpoch(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node agent\n")}
	for name, c := range map[string]struct {
		files []receiptFile
		want  string
	}{
		"no compat": {[]receiptFile{agent}, pinnedReceiptNoCompatSHA256},
		"compat v1": {[]receiptFile{agent, {release.CompatPath, 0644, compatV1Record(t)}}, pinnedReceiptCompatV1SHA256},
	} {
		t.Run(name, func(t *testing.T) {
			got := pinnedReceipt(t, c.files)
			sum := sha256.Sum256(got)
			if hex.EncodeToString(sum[:]) != c.want {
				t.Fatalf("receipt %s changed: %x\n%s", name, sum, got)
			}
		})
	}
}
