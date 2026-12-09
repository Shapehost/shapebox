package main

import (
	"flag"
	"io"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

// The producer signs manifest format 4 (rename slice R5); the flag exists so a request
// for an older format is refused by name rather than ignored.
func TestManifestFormatFlagDefaultsToFormat4(t *testing.T) {
	for _, c := range []struct {
		args []string
		want int
	}{
		{nil, release.Format},
		{[]string{"-manifest-format", "4"}, release.Format},
		{[]string{"-manifest-format", "3"}, 3},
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
	if release.Format != 4 {
		t.Fatal("Format", release.Format)
	}
}
