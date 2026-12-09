package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// REL-04: `shapebox release verify` accepts a release only with LICENSE, NOTICE and
// THIRD_PARTY_NOTICES at the archive root. A manifest validly signed as format 4
// without one of them is refused by verify and extract alike, and extract publishes
// nothing.
func TestReleaseRequiresLicenseFiles(t *testing.T) {
	agent := []byte("node agent\n")
	all := completeReceiptFiles([]receiptFile{{"bin/node-agent", 0755, agent}})
	args, m := signedReceiptReleaseFormat(t, all, release.Format)
	var out bytes.Buffer
	if e := releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), preU1Receipt(t, m)) || !strings.Contains(out.String(), `"format":4`) {
		t.Fatalf("format-4 receipt:\n%s", out.Bytes())
	}
	// Positive control for the extract refusals below: the complete release extracts.
	good := filepath.Join(protectedParent(t), "release")
	out.Reset()
	if e := releaseCommand(append(append([]string{"extract"}, args[1:]...), "--destination", good), &out); e != nil {
		t.Fatal("complete release does not extract", e)
	}
	if b, e := os.ReadFile(filepath.Join(good, release.LicensePath)); e != nil || !bytes.Equal(b, receiptLicenseFiles[0].data) {
		t.Fatal("extracted LICENSE", e)
	}
	for _, name := range []string{release.LicensePath, release.NoticePath, release.ThirdPartyNoticesPath} {
		t.Run(name, func(t *testing.T) {
			var files []receiptFile
			for _, f := range all {
				if f.path != name {
					files = append(files, f)
				}
			}
			_, key, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			// Sign refuses this manifest, so sign it raw under the release domain.
			args2, m2 := unsignedReceiptRelease(t, files, release.Format, key)
			if _, _, e = release.Sign(m2, key); e == nil {
				t.Fatal("Sign accepted a manifest without", name)
			}
			resignRaw(t, args2, m2, key, "shapebox/release-manifest/v1\x00")
			out.Reset()
			if e = releaseCommand(args2, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
				t.Fatal("release without", name, "verified:", e, out.String())
			}
			parent := protectedParent(t)
			dest := filepath.Join(parent, "release")
			extract := append([]string{"extract"}, args2[1:]...)
			extract = append(extract, "--destination", dest)
			out.Reset()
			if e = releaseCommand(extract, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
				t.Fatal("release without", name, "extracted:", e, out.String())
			}
			if _, e = os.Lstat(dest); !os.IsNotExist(e) {
				t.Fatal("refused extraction published", e)
			}
			// Nothing else is left behind either (extract stages beside the destination).
			if left, e := os.ReadDir(parent); e != nil || len(left) != 0 {
				t.Fatal("refused extraction left entries", left, e)
			}
		})
	}
}
