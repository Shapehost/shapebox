package main

import (
	"flag"
	"io"
	"strings"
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

func TestReviewPins(t *testing.T) {
	commit := strings.Repeat("a", 40)
	archive := strings.Repeat("b", 64)
	key := strings.Repeat("c", 64)
	fs := flag.NewFlagSet("release-build", flag.ContinueOnError)
	o := options(fs)
	if o.ExpectedSourceCommit != "" || o.ExpectedArchiveSHA256 != "" || o.ExpectedKeyID != "" {
		t.Fatal("review pins must be optional")
	}
	if err := fs.Parse([]string{"--expected-source-commit", commit, "--expected-archive-sha256=" + archive, "--expected-key-id", key}); err != nil {
		t.Fatal(err)
	}
	if o.ExpectedSourceCommit != commit || o.ExpectedArchiveSHA256 != archive || o.ExpectedKeyID != key {
		t.Fatal("review pins differ from the supplied values")
	}
}

func TestReviewPinsRejectEmptyAndRepeatedFlags(t *testing.T) {
	for _, name := range []string{"expected-source-commit", "expected-archive-sha256", "expected-key-id"} {
		t.Run(name, func(t *testing.T) {
			for _, args := range [][]string{
				{"--" + name + "="},
				{"--" + name, ""},
				{"--" + name, "first", "-" + name + "=first"},
				{"--" + name, "first", "--" + name, "second"},
				{"--" + name, "first", "--" + name + "="},
			} {
				fs := flag.NewFlagSet("release-build", flag.ContinueOnError)
				fs.SetOutput(io.Discard)
				options(fs)
				if err := fs.Parse(args); err == nil {
					t.Fatalf("accepted %q", args)
				}
			}
		})
	}
}
