package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

func receiptSBOM(bin []byte, name string) []byte {
	sum := sha256.Sum256(bin)
	return []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"bin/` + name + `","SPDXID":"SPDXRef-Package-` + name + `","versionInfo":"v1.2.3","checksums":[{"algorithm":"SHA256","checksumValue":"` + hex.EncodeToString(sum[:]) + `"}]}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Package-` + name + `"}]}` + "\n")
}

func preU1Receipt(t *testing.T, m release.Manifest) []byte {
	t.Helper()
	var want bytes.Buffer
	if e := json.NewEncoder(&want).Encode(struct {
		Operation string           `json:"operation"`
		Manifest  release.Manifest `json:"manifest"`
	}{"verify", m}); e != nil {
		t.Fatal(e)
	}
	return want.Bytes()
}

// resignRaw writes the manifest and signature of a release written by
// unsignedReceiptRelease or signedReceiptReleaseKey: m encoded like release.Canonical without its checks, signed
// with key under domain. It returns the verify arguments unchanged.
func resignRaw(t *testing.T, args []string, m release.Manifest, key ed25519.PrivateKey, domain string) []string {
	t.Helper()
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if e = os.WriteFile(args[2], raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(args[4], ed25519.Sign(key, append([]byte(domain), raw...)), 0600); e != nil {
		t.Fatal(e)
	}
	return args
}

// REL-11: a format-4 release verifies with the receipt shape unchanged since U1 only
// when every binary's SBOM describes it, and is refused with one for another binary.
func TestReleaseVerifySBOMRequirement(t *testing.T) {
	agent := []byte("node agent\n")
	bin := receiptFile{"bin/node-agent", 0755, agent}
	args, m := signedReceiptRelease(t, []receiptFile{bin})
	var out bytes.Buffer
	if e := releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), preU1Receipt(t, m)) || !strings.Contains(out.String(), `"format":4,"product":"shapebox"`) {
		t.Fatalf("format-4 receipt:\n%s", out.Bytes())
	}
	other := receiptSBOM([]byte("other binary\n"), "node-agent")
	args, _ = signedReceiptRelease(t, []receiptFile{bin, {"sbom/node-agent.spdx.json", 0644, other}})
	out.Reset()
	if e := releaseCommand(args, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
		t.Fatal("release with an SBOM for another binary", e, out.String())
	}
}

// Rename slice R5: `shapebox release verify` refuses a pre-rename agents-cloud release
// (formats 1-3, signed under agents-cloud/release-manifest/v1 as release-build made
// them) with an error that names the format and the verifier to use instead.
func TestReleaseVerifyRefusesPreRenameFormatsByName(t *testing.T) {
	for _, format := range []int{1, 2, 3} {
		t.Run(strconv.Itoa(format), func(t *testing.T) {
			_, key, e := ed25519.GenerateKey(nil)
			if e != nil {
				t.Fatal(e)
			}
			args, m := signedReceiptReleaseKey(t, completeReceiptFiles([]receiptFile{{"bin/node-agent", 0755, []byte("node agent\n")}}), release.Format, key)
			m.Format, m.Product = format, "agents-cloud"
			resignRaw(t, args, m, key, "agents-cloud/release-manifest/v1\x00")
			var out bytes.Buffer
			e = releaseCommand(args, &out)
			if !errors.Is(e, release.ErrUnsupportedFormat) || out.Len() != 0 {
				t.Fatal("pre-rename release", e, out.String())
			}
			for _, want := range []string{"release verify failed", "manifest format " + strconv.Itoa(format) + " is not supported", "only format 4", "verify-bootstrap-v3.py"} {
				if !strings.Contains(e.Error(), want) {
					t.Fatalf("refusal %q lacks %q", e, want)
				}
			}
		})
	}
}
