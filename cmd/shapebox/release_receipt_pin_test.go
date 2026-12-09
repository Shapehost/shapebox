package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// Receipt digests first measured at the REL-05 A0 commit, before compat.json version
// 2 and --min-security-epoch existed (docs/design/release-anti-rollback.md §5), for a
// format-1 release (3860a194..., e9df99cb...). Rename slice R5 re-measured them for
// the same releases as format 4 (product shapebox, SBOMs and licence files, the record
// at share/shapebox/compat.json): a release without compat.json and one with a
// version-1 record must keep producing exactly these receipt bytes.
const (
	pinnedReceiptNoCompatSHA256 = "a6e5cf3b93f44c370998acae6793b7f0f630bad94c1edafbc10ab6e3c47ff9cd"
	pinnedReceiptCompatV1SHA256 = "affca3ea1db76b56de35367fcfa64699db5c3c7832b7f9cfe1e68c8ac4e5e535"
)

func pinnedReceipt(t *testing.T, files []receiptFile, extra ...string) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	args, _ := signedReceiptReleaseKey(t, completeReceiptFiles(files), release.Format, key)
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

// TestReleaseReceiptUnchangedByZeroFloor pins that --min-security-epoch 0 checks
// nothing and leaves both pinned receipts byte-identical.
func TestReleaseReceiptUnchangedByZeroFloor(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node agent\n")}
	for name, c := range map[string]struct {
		files []receiptFile
		want  string
	}{
		"no compat": {[]receiptFile{agent}, pinnedReceiptNoCompatSHA256},
		"compat v1": {[]receiptFile{agent, {release.CompatPath, 0644, compatV1Record(t)}}, pinnedReceiptCompatV1SHA256},
	} {
		sum := sha256.Sum256(pinnedReceipt(t, c.files, "--min-security-epoch", "0"))
		if hex.EncodeToString(sum[:]) != c.want {
			t.Fatalf("receipt %s changed at floor 0: %x", name, sum)
		}
	}
}

func compatV2Record(t *testing.T, epoch int) []byte {
	t.Helper()
	record, e := release.CanonicalCompat(release.Compat{Version: 2, Release: "v1.2.3", SourceCommit: strings.Repeat("a", 40), CPMinSchemaVersion: 75, NodeRollbackFloor: "v1.2.0", SecurityEpoch: &epoch, PreflightDigestVersion: 2, SnapshotFormat: "fc-1.16", TransitionFrom: []string{}})
	if e != nil {
		t.Fatal(e)
	}
	return record
}

// TestReleaseMinSecurityEpochFlag is the CLI half of design §3.6: the flag refuses
// a release below it with release_below_security_floor, for verify and extract, and
// the receipt of a version 2 release reports its epoch through the compat object.
func TestReleaseMinSecurityEpochFlag(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node agent\n")}
	for name, c := range map[string]struct {
		files []receiptFile
		epoch int
	}{
		"no compat": {[]receiptFile{agent}, 0},
		"compat v1": {[]receiptFile{agent, {release.CompatPath, 0644, compatV1Record(t)}}, 0},
		"compat v2": {[]receiptFile{agent, {release.CompatPath, 0644, compatV2Record(t, 2)}}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			args, _ := signedReceiptRelease(t, c.files)
			for _, floor := range []string{"0", "1", "2", "3", "65535"} {
				for _, op := range []string{"verify", "extract"} {
					a := append([]string{op}, args[1:]...)
					parent := protectedParent(t)
					if op == "extract" {
						a = append(a, "--destination", parent+"/out")
					}
					var out bytes.Buffer
					e := releaseCommand(append(a, "--min-security-epoch", floor), &out)
					n := map[string]int{"0": 0, "1": 1, "2": 2, "3": 3, "65535": 65535}[floor]
					if c.epoch >= n {
						if e != nil {
							t.Fatalf("%s floor %s: %v", op, floor, e)
						}
						if op == "verify" && c.epoch > 0 && !strings.Contains(out.String(), `"security_epoch":2,`) {
							t.Fatalf("receipt does not report the epoch: %s", out.String())
						}
						continue
					}
					if e == nil || !errors.Is(e, release.ErrBelowSecurityFloor) || !strings.Contains(e.Error(), "release_below_security_floor") || out.Len() != 0 {
						t.Fatalf("%s floor %s accepted epoch %d: %v %s", op, floor, c.epoch, e, out.String())
					}
					if _, se := os.Lstat(parent + "/out"); se == nil {
						t.Fatal("refused extract published")
					}
				}
			}
		})
	}
	// A release at the largest epoch passes every well-formed floor, so each refusal
	// below is the flag's form and not the floor.
	args, _ := signedReceiptRelease(t, []receiptFile{agent, {release.CompatPath, 0644, compatV2Record(t, 65535)}})
	if e := releaseCommand(append(append([]string{}, args...), "--min-security-epoch", "65535"), io.Discard); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"-1", "65536", "01", "00", "1.0", "0x1", "+1", " 1", "one", "99999999999999999999", ""} {
		var out bytes.Buffer
		if e := releaseCommand(append(append([]string{}, args...), "--min-security-epoch", bad), &out); e == nil || out.Len() != 0 {
			t.Fatalf("--min-security-epoch %q accepted", bad)
		}
	}
}

// protectedParent is a fresh directory under the home directory, which extract
// accepts as a protected destination parent (unlike a shared temporary directory).
func protectedParent(t *testing.T) string {
	t.Helper()
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	p, e := os.MkdirTemp(home, ".release-cli-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(p) })
	return p
}
