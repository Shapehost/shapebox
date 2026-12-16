package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Rename slice R5 (docs/design/rename-shapebox.md §4.3.2, owner answer Q6): the
// verifier accepts only manifest format 4, product shapebox, signed under
// shapebox/release-manifest/v1. Formats 1-3 (agents-cloud releases) are refused with
// a *FormatError that names the format; they are verified by their own tools.

const (
	format4Domain    = "shapebox/release-manifest/v1\x00"
	preRenameDomain  = "agents-cloud/release-manifest/v1\x00"
	preRenameProduct = "agents-cloud"
)

// signUnder writes m, encoded like Canonical without its checks, and its signature
// under the given domain.
func signUnder(t *testing.T, f fixture, m Manifest, domain string) []byte {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	b = append(b, '\n')
	if e = os.WriteFile(f.mp, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.sp, ed25519.Sign(f.key, append([]byte(domain), b...)), 0600); e != nil {
		t.Fatal(e)
	}
	return b
}

// refused requires Verify and Extract to refuse f with ErrInvalid, publishing nothing,
// and returns Verify's error.
func refused(t *testing.T, f fixture) error {
	t.Helper()
	_, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant)
	if !errors.Is(e, ErrInvalid) {
		t.Fatal("verified", e)
	}
	parent := protectedTestParent(t)
	if _, x := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(x, ErrInvalid) {
		t.Fatal("extracted", x)
	}
	assertNothingPublished(t, parent)
	return e
}

func TestFormat4Constants(t *testing.T) {
	if Format != 4 || Product != "shapebox" || domain != format4Domain || CompatPath != "share/shapebox/compat.json" {
		t.Fatal("format 4 identity", Format, Product, strconv.Quote(domain), CompatPath)
	}
}

// A valid signature and the signed key ID must independently match the
// operator's trusted key. Exercise all eight combinations with two test keys.
func TestFormat4TrustedKey(t *testing.T) {
	a, b := releaseFixture(t, nil), releaseFixture(t, nil)
	if a.m.KeyID == b.m.KeyID {
		t.Fatal("expected distinct signing keys")
	}
	keys := map[string]fixture{"A": a, "B": b}
	for signer, f := range keys {
		for claim, claimed := range keys {
			m := f.m
			m.KeyID = claimed.m.KeyID
			// Sign refuses a different key ID. Use the raw signer to exercise
			// the consumer with a valid signature over that inconsistent claim.
			signUnder(t, f, m, format4Domain)
			for trust, trusted := range keys {
				t.Run("signer"+signer+"/id"+claim+"/trust"+trust, func(t *testing.T) {
					input := f
					input.pub = trusted.pub
					if signer != trust || claim != trust {
						refused(t, input)
						return
					}
					if err := input.verify(); err != nil {
						t.Fatal(err)
					}
					dest := filepath.Join(protectedTestParent(t), "release")
					if _, err := Extract(context.Background(), input.mp, input.sp, input.ap, input.pub, faultWant, dest); err != nil {
						t.Fatal(err)
					}
					if got, err := os.ReadFile(filepath.Join(dest, releaseBinary)); err != nil || !bytes.Equal(got, input.payload) {
						t.Fatal("extracted companion mismatch", err)
					}
				})
			}
		}
	}
}

// The signature domain is shapebox/release-manifest/v1: a format-4 release signed
// under the frozen agents-cloud domain, or under none, is refused.
func TestFormat4RefusesAnotherSignatureDomain(t *testing.T) {
	good := releaseFixture(t, nil)
	if e := good.verify(); e != nil {
		t.Fatal(e)
	}
	for name, d := range map[string]string{
		"pre-rename domain":   preRenameDomain,
		"no domain":           "",
		"no separator":        strings.TrimSuffix(format4Domain, "\x00"),
		"printable separator": "shapebox/release-manifest/v1\\x00",
		"v2":                  "shapebox/release-manifest/v2\x00",
	} {
		t.Run(name, func(t *testing.T) {
			f := releaseFixture(t, nil)
			signUnder(t, f, f.m, d)
			refused(t, f)
		})
	}
	// The control: the same encoding under the format-4 domain verifies.
	f := releaseFixture(t, nil)
	signUnder(t, f, f.m, format4Domain)
	if e := f.verify(); e != nil {
		t.Fatal("control", e)
	}
}

// The product is shapebox: a signed format-4 manifest naming another product is
// refused, and Sign refuses to produce one.
func TestFormat4RefusesAnotherProduct(t *testing.T) {
	for _, product := range []string{preRenameProduct, "", "Shapebox", "shapebox "} {
		t.Run(strconv.Quote(product), func(t *testing.T) {
			f := releaseFixture(t, nil)
			m := f.m
			m.Product = product
			if _, _, e := Sign(m, f.key); !errors.Is(e, ErrInvalid) {
				t.Fatal("Sign accepted product", product, e)
			}
			signUnder(t, f, m, format4Domain)
			refused(t, f)
		})
	}
}

// Formats 1-3 are pre-rename agents-cloud releases, refused with a *FormatError that
// names the format, whether signed under the old domain (as they were built) or the
// new one; and so is any other format. Sign refuses them the same way.
func TestPreRenameFormatsRefusedByName(t *testing.T) {
	for _, format := range []int{1, 2, 3, 0, 5, -1} {
		for _, signed := range []struct{ product, domain string }{{preRenameProduct, preRenameDomain}, {Product, format4Domain}} {
			t.Run(strconv.Itoa(format)+"/"+signed.product, func(t *testing.T) {
				f := sbomRelease(t, Format, goodLicenseFiles(t), nil, false)
				m := f.m
				m.Format, m.Product = format, signed.product
				if _, _, e := Sign(m, f.key); !errors.Is(e, ErrUnsupportedFormat) {
					t.Fatal("Sign", e)
				}
				if _, e := Canonical(m); !errors.Is(e, ErrUnsupportedFormat) || !errors.Is(e, ErrInvalid) {
					t.Fatal("Canonical", e)
				}
				signUnder(t, f, m, signed.domain)
				e := refused(t, f)
				var fe *FormatError
				if !errors.As(e, &fe) || fe.Format != format || !errors.Is(e, ErrUnsupportedFormat) {
					t.Fatalf("format %d refusal: %v", format, e)
				}
				for _, want := range []string{"release_manifest_format_unsupported", "manifest format " + strconv.Itoa(format) + " ", "only format 4", "verify-bootstrap-v3.py"} {
					if !strings.Contains(e.Error(), want) {
						t.Fatalf("format %d refusal %q lacks %q", format, e, want)
					}
				}
			})
		}
	}
}

// Lowering a format-4 manifest's format under its original signature is refused by
// the format, before the signature could matter.
func TestFormat4CannotBeLoweredUnderItsSignature(t *testing.T) {
	f := releaseFixture(t, nil)
	b, e := os.ReadFile(f.mp)
	if e != nil {
		t.Fatal(e)
	}
	for _, format := range []string{"1", "2", "3"} {
		down := bytes.Replace(b, []byte(`{"format":4,`), []byte(`{"format":`+format+`,`), 1)
		if bytes.Equal(down, b) {
			t.Fatal("fixture manifest does not start with format 4")
		}
		if e = os.WriteFile(f.mp, down, 0600); e != nil {
			t.Fatal(e)
		}
		var fe *FormatError
		if e := refused(t, f); !errors.As(e, &fe) || strconv.Itoa(fe.Format) != format {
			t.Fatal("lowered to", format, e)
		}
	}
}

// The compatibility record is read only at share/shapebox/compat.json. A format-4
// release carrying a valid record at the pre-rename path has no record: the file is
// an ordinary signed entry, the receipt omits compat, and extraction publishes it
// verbatim.
func TestFormat4IgnoresThePreRenameCompatPath(t *testing.T) {
	const oldPath = "share/" + preRenameProduct + "/compat.json"
	f := multiFileFixture(t, []releaseFile{{"bin/node-agent", 0755, []byte("node agent\n")}, {oldPath, 0644, []byte(compatGolden)}})
	want := Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}
	if _, record, e := VerifyWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want); e != nil || record != nil {
		t.Fatal("pre-rename compat path read as the record", record, e)
	}
	dest := filepath.Join(protectedTestParent(t), "release")
	_, record, e := ExtractWithCompat(context.Background(), f.mp, f.sp, f.ap, f.pub, want, dest)
	if e != nil || record != nil {
		t.Fatal("extract read the pre-rename compat path", record, e)
	}
	if b, e := os.ReadFile(filepath.Join(dest, oldPath)); e != nil || string(b) != compatGolden {
		t.Fatal("ordinary entry not published", e)
	}
	if _, e := os.Lstat(filepath.Join(dest, CompatPath)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("record appeared at the format-4 path", e)
	}
}
