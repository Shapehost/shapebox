package release

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// REL-04: a FormatLicense manifest requires LICENSE, NOTICE and THIRD_PARTY_NOTICES at
// the archive root (plus every FormatSBOM rule); format 1 and FormatSBOM manifests,
// every release built before it, are unchanged.

func goodLicenseFiles(t *testing.T) map[string][]byte {
	return merge(goodSBOMFiles(t), map[string][]byte{
		LicensePath:           []byte("Apache License\nVersion 2.0, January 2004\n"),
		NoticePath:            []byte("agents-cloud\nCopyright 2026 The agents-cloud Authors\n"),
		ThirdPartyNoticesPath: []byte("THIRD-PARTY NOTICES\n"),
	})
}

func TestFormatLicenseReleaseVerifiesAndExtracts(t *testing.T) {
	good := goodLicenseFiles(t)
	f := sbomRelease(t, FormatLicense, good, nil, false)
	if m, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil || m.Format != FormatLicense {
		t.Fatal("format-3 release with licence files", e)
	}
	dest := filepath.Join(protectedTestParent(t), "release")
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{LicensePath, NoticePath, ThirdPartyNoticesPath} {
		if b, e := os.ReadFile(filepath.Join(dest, p)); e != nil || !bytes.Equal(b, good[p]) {
			t.Fatal("extracted", p, e)
		}
	}
}

// Older releases: format 1 and format 2 without any licence file verify as before
// (the M5 lab releases are format 1 without LICENSE or NOTICE).
func TestOlderFormatsDoNotRequireLicense(t *testing.T) {
	for _, format := range []int{1, FormatSBOM} {
		for name, extra := range map[string]map[string][]byte{
			"none":          goodSBOMFiles(t),
			"notices_only":  merge(goodSBOMFiles(t), map[string][]byte{ThirdPartyNoticesPath: []byte("n\n")}),
			"empty_license": merge(goodSBOMFiles(t), map[string][]byte{LicensePath: {}}),
		} {
			t.Run(name, func(t *testing.T) {
				f := sbomRelease(t, format, extra, nil, false)
				if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil {
					t.Fatal("older-format release refused", format, e)
				}
			})
		}
	}
}

func TestFormatLicenseRefusesMissingOrMalformedLicenseFiles(t *testing.T) {
	good := goodLicenseFiles(t)
	big := bytes.Repeat([]byte("x"), MaxLicenseFileBytes+1)
	cases := map[string]struct {
		extra map[string][]byte
		modes map[string]int64
	}{
		"no_license":         {merge(good, map[string][]byte{LicensePath: nil}), nil},
		"no_notice":          {merge(good, map[string][]byte{NoticePath: nil}), nil},
		"no_third_party":     {merge(good, map[string][]byte{ThirdPartyNoticesPath: nil}), nil},
		"none":               {goodSBOMFiles(t), nil},
		"nested_license":     {merge(good, map[string][]byte{LicensePath: nil, "share/LICENSE": good[LicensePath]}), nil},
		"lowercase_notice":   {merge(good, map[string][]byte{NoticePath: nil, "notice": good[NoticePath]}), nil},
		"empty_license":      {merge(good, map[string][]byte{LicensePath: {}}), nil},
		"empty_notice":       {merge(good, map[string][]byte{NoticePath: {}}), nil},
		"empty_third_party":  {merge(good, map[string][]byte{ThirdPartyNoticesPath: {}}), nil},
		"oversize_license":   {merge(good, map[string][]byte{LicensePath: big}), nil},
		"oversize_notice":    {merge(good, map[string][]byte{NoticePath: big}), nil},
		"executable_license": {good, map[string]int64{LicensePath: 0755}},
		"executable_notice":  {good, map[string]int64{NoticePath: 0755}},
		"executable_notices": {good, map[string]int64{ThirdPartyNoticesPath: 0755}},
		"missing_sbom":       {merge(good, map[string][]byte{"sbom/vmctl.spdx.json": nil}), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := sbomRelease(t, FormatLicense, c.extra, c.modes, true)
			if _, _, e := Sign(f.m, f.key); !errors.Is(e, ErrInvalid) {
				t.Fatal("Sign accepted a format-3 manifest without its licence files", e)
			}
			if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
				t.Fatal("format-3 release without its licence files verified", e)
			}
			parent := protectedTestParent(t)
			if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(e, ErrInvalid) {
				t.Fatal("format-3 release without its licence files extracted", e)
			}
			assertNothingPublished(t, parent)
		})
	}
	// The size bounds are inclusive.
	edge := merge(good, map[string][]byte{LicensePath: bytes.Repeat([]byte("x"), MaxLicenseFileBytes), NoticePath: bytes.Repeat([]byte("y"), MaxLicenseFileBytes)})
	f := sbomRelease(t, FormatLicense, edge, nil, false)
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil {
		t.Fatal("licence files at the size bound refused", e)
	}
	m := f.m
	m.Format = FormatLicense + 1
	if _, e := Canonical(m); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown manifest format accepted", e)
	}
}

// A tampered LICENSE under the unchanged signed manifest fails its signed digest.
func TestFormatLicenseRefusesTamperedLicense(t *testing.T) {
	good := goodLicenseFiles(t)
	f := sbomRelease(t, FormatLicense, good, nil, false)
	tampered := sbomRelease(t, FormatLicense, merge(good, map[string][]byte{LicensePath: []byte("Apache License\nVersion 2.0, January 2005\n")}), nil, false)
	b, e := os.ReadFile(tampered.ap)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.ap, b, 0600); e != nil {
		t.Fatal(e)
	}
	m := f.m
	m.Archive = tampered.m.Archive
	signRaw(t, f, m)
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
		t.Fatal("tampered LICENSE verified", e)
	}
	parent := protectedTestParent(t)
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(e, ErrInvalid) {
		t.Fatal("tampered LICENSE extracted", e)
	}
	assertNothingPublished(t, parent)
}

// The format is signed: lowering a format-3 manifest to format 2 under its original
// signature, to skip the licence requirement, breaks the signature.
func TestFormatLicenseCannotBeDowngradedUnderItsSignature(t *testing.T) {
	f := sbomRelease(t, FormatLicense, goodLicenseFiles(t), nil, false)
	b, e := os.ReadFile(f.mp)
	if e != nil {
		t.Fatal(e)
	}
	down := bytes.Replace(b, []byte(`{"format":3,`), []byte(`{"format":2,`), 1)
	if bytes.Equal(down, b) {
		t.Fatal("fixture manifest does not start with format 3")
	}
	if e = os.WriteFile(f.mp, down, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
		t.Fatal("format-3 manifest lowered to format 2 verified under its signature", e)
	}
}
