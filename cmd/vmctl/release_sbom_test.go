package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/release"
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

// REL-11: a format-1 release (any SBOM content or none) keeps the exact receipt it
// had before; a format-2 release verifies with the same receipt shape only when every
// binary's SBOM describes it, and is refused without one or with a wrong one.
func TestReleaseVerifySBOMRequirementByManifestFormat(t *testing.T) {
	agent := []byte("node agent\n")
	bin := receiptFile{"bin/node-agent", 0755, agent}
	good := receiptFile{"sbom/node-agent.spdx.json", 0644, receiptSBOM(agent, "node-agent")}
	for name, files := range map[string][]receiptFile{
		"format1_no_sbom":      {bin},
		"format1_sbom":         {bin, good},
		"format1_unbound_sbom": {bin, {"sbom/node-agent.spdx.json", 0644, []byte("not spdx\n")}},
	} {
		t.Run(name, func(t *testing.T) {
			args, m := signedReceiptRelease(t, files)
			var out bytes.Buffer
			if e := releaseCommand(args, &out); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(out.Bytes(), preU1Receipt(t, m)) {
				t.Fatalf("format-1 receipt changed:\n%s", out.Bytes())
			}
		})
	}
	args, m := signedReceiptReleaseFormat(t, []receiptFile{bin, good}, release.FormatSBOM)
	var out bytes.Buffer
	if e := releaseCommand(args, &out); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(out.Bytes(), preU1Receipt(t, m)) || !strings.Contains(out.String(), `"format":2`) {
		t.Fatalf("format-2 receipt:\n%s", out.Bytes())
	}
	other := receiptSBOM([]byte("other binary\n"), "node-agent")
	args, _ = signedReceiptReleaseFormat(t, []receiptFile{bin, {"sbom/node-agent.spdx.json", 0644, other}}, release.FormatSBOM)
	out.Reset()
	if e := releaseCommand(args, &out); e == nil || !strings.Contains(e.Error(), "invalid release artifact") || out.Len() != 0 {
		t.Fatal("format-2 release with an SBOM for another binary", e, out.String())
	}
}
