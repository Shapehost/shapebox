package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// REL-04, the release-build default since 2026-12-06: `shapebox release verify` accepts a
// format-3 release only with LICENSE, NOTICE and THIRD_PARTY_NOTICES at the archive
// root. A manifest validly signed as format 3 without one of them is refused by verify
// and extract alike, and extract publishes nothing.
func TestReleaseFormatLicenseRequiresLicenseFiles(t *testing.T) {
	agent := []byte("node agent\n")
	bin := receiptFile{"bin/node-agent", 0755, agent}
	sbom := receiptFile{"sbom/node-agent.spdx.json", 0644, receiptSBOM(agent, "node-agent")}
	license := receiptFile{release.LicensePath, 0644, []byte("Apache License\nVersion 2.0, January 2004\n")}
	notice := receiptFile{release.NoticePath, 0644, []byte("agents-cloud\n")}
	third := receiptFile{release.ThirdPartyNoticesPath, 0644, []byte("THIRD-PARTY NOTICES\n")}
	// Canonical paths are sorted: upper case sorts before "bin/" and "sbom/".
	all := []receiptFile{license, notice, third, bin, sbom}
	args, m := signedReceiptReleaseFormat(t, all, release.FormatLicense)
	var out bytes.Buffer
	if e := releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), preU1Receipt(t, m)) || !strings.Contains(out.String(), `"format":3`) {
		t.Fatalf("format-3 receipt:\n%s", out.Bytes())
	}
	// Positive control for the extract refusals below: the complete release extracts.
	good := filepath.Join(protectedParent(t), "release")
	out.Reset()
	if e := releaseCommand(append(append([]string{"extract"}, args[1:]...), "--destination", good), &out); e != nil {
		t.Fatal("complete format-3 release does not extract", e)
	}
	if b, e := os.ReadFile(filepath.Join(good, release.LicensePath)); e != nil || !bytes.Equal(b, license.data) {
		t.Fatal("extracted LICENSE", e)
	}
	for i, name := range []string{release.LicensePath, release.NoticePath, release.ThirdPartyNoticesPath} {
		t.Run(name, func(t *testing.T) {
			files := append(append([]receiptFile{}, all[:i]...), all[i+1:]...)
			_, key, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			// Sign refuses this manifest as format 3, so sign it as format 1 and then
			// re-sign the same manifest, raised to format 3, under the release domain.
			args, m := signedReceiptReleaseKey(t, files, 1, key)
			m.Format = release.FormatLicense
			if _, _, e = release.Sign(m, key); e == nil {
				t.Fatal("Sign accepted a format-3 manifest without", name)
			}
			raw, e := json.Marshal(m)
			if e != nil {
				t.Fatal(e)
			}
			raw = append(raw, '\n')
			manifest, signature := args[2], args[4]
			if e = os.WriteFile(manifest, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(signature, ed25519.Sign(key, append([]byte("agents-cloud/release-manifest/v1\x00"), raw...)), 0600); e != nil {
				t.Fatal(e)
			}
			out.Reset()
			if e = releaseCommand(args, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
				t.Fatal("format-3 release without", name, "verified:", e, out.String())
			}
			parent := protectedParent(t)
			dest := filepath.Join(parent, "release")
			extract := append([]string{"extract"}, args[1:]...)
			extract = append(extract, "--destination", dest)
			out.Reset()
			if e = releaseCommand(extract, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
				t.Fatal("format-3 release without", name, "extracted:", e, out.String())
			}
			if _, e = os.Lstat(dest); !os.IsNotExist(e) {
				t.Fatal("refused extraction published", e)
			}
			// Nothing else is left behind either (extract stages beside the destination).
			if left, e := os.ReadDir(parent); e != nil || len(left) != 0 {
				t.Fatal("refused extraction left entries", left, e)
			}
			// The same manifest as format 1 is an ordinary release.
			args1, _ := signedReceiptReleaseKey(t, files, 1, key)
			out.Reset()
			if e = releaseCommand(args1, &out); e != nil {
				t.Fatal("format-1 release without", name, e)
			}
		})
	}
}
