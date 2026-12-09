package main

import (
	"flag"
	"io"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// The producer default is manifest format 3 (owner decision 2026-12-06, after the M5
// track closed); formats 1 and 2 stay selectable.
func TestManifestFormatFlagDefaultsToLicenseFormat(t *testing.T) {
	for _, c := range []struct {
		args []string
		want int
	}{
		{nil, release.FormatLicense},
		{[]string{"-manifest-format", "1"}, 1},
		{[]string{"-manifest-format", "2"}, release.FormatSBOM},
		{[]string{"-manifest-format", "3"}, release.FormatLicense},
	} {
		fs := flag.NewFlagSet("release-build", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		o := options(fs)
		if e := fs.Parse(c.args); e != nil {
			t.Fatal(e)
		}
		if o.ManifestFormat != c.want || o.Repository != "." || o.GoBinary != "go" {
			t.Fatalf("%v: %+v", c.args, *o)
		}
	}
	if release.FormatLicense != 3 {
		t.Fatal("FormatLicense", release.FormatLicense)
	}
}
