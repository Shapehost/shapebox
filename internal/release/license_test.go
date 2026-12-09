package release

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// REL-04: a manifest requires LICENSE, NOTICE and THIRD_PARTY_NOTICES at the archive
// root (plus every SBOM rule).

func goodLicenseFiles(t *testing.T) map[string][]byte {
	return merge(goodSBOMFiles(t), licenseFixtureFiles)
}

func TestReleaseWithLicenseFilesVerifiesAndExtracts(t *testing.T) {
	good := goodLicenseFiles(t)
	f := sbomRelease(t, Format, good, nil, false)
	if m, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil || m.Format != Format {
		t.Fatal("format-4 release with licence files", e)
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

func TestRefusesMissingOrMalformedLicenseFiles(t *testing.T) {
	good := goodLicenseFiles(t)
	big := bytes.Repeat([]byte("x"), MaxLicenseFileBytes+1)
	cases := map[string]struct {
		extra map[string][]byte
		modes map[string]int64
	}{
		"no_license":         {merge(good, map[string][]byte{LicensePath: nil}), nil},
		"no_notice":          {merge(good, map[string][]byte{NoticePath: nil}), nil},
		"no_third_party":     {merge(good, map[string][]byte{ThirdPartyNoticesPath: nil}), nil},
		"none":               {merge(good, map[string][]byte{LicensePath: nil, NoticePath: nil, ThirdPartyNoticesPath: nil}), nil},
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
		"missing_sbom":       {merge(good, map[string][]byte{"sbom/shapebox.spdx.json": nil}), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := sbomRelease(t, Format, c.extra, c.modes, true)
			if _, _, e := Sign(f.m, f.key); !errors.Is(e, ErrInvalid) {
				t.Fatal("Sign accepted a manifest without its licence files", e)
			}
			if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); !errors.Is(e, ErrInvalid) {
				t.Fatal("release without its licence files verified", e)
			}
			parent := protectedTestParent(t)
			if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, filepath.Join(parent, "release")); !errors.Is(e, ErrInvalid) {
				t.Fatal("release without its licence files extracted", e)
			}
			assertNothingPublished(t, parent)
		})
	}
	// The size bounds are inclusive.
	edge := merge(good, map[string][]byte{LicensePath: bytes.Repeat([]byte("x"), MaxLicenseFileBytes), NoticePath: bytes.Repeat([]byte("y"), MaxLicenseFileBytes)})
	f := sbomRelease(t, Format, edge, nil, false)
	if _, e := Verify(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant); e != nil {
		t.Fatal("licence files at the size bound refused", e)
	}
}

// A tampered LICENSE under the unchanged signed manifest fails its signed digest.
func TestRefusesTamperedLicense(t *testing.T) {
	good := goodLicenseFiles(t)
	f := sbomRelease(t, Format, good, nil, false)
	tampered := sbomRelease(t, Format, merge(good, map[string][]byte{LicensePath: []byte("Apache License\nVersion 2.0, January 2005\n")}), nil, false)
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
