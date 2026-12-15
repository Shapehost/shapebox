package releasebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

func readManifest(t *testing.T, path string) release.Manifest {
	t.Helper()
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var m release.Manifest
	if e = json.Unmarshal(raw, &m); e != nil {
		t.Fatal(e)
	}
	return m
}

// extractVerified verifies a built release and returns its file contents by path.
func extractVerified(t *testing.T, o Options, r Result) map[string][]byte {
	t.Helper()
	key, _, e := loadKey(o.SigningKeyFile)
	if e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(filepath.Dir(o.Repository), "extract-"+filepath.Base(o.OutputDir))
	if _, e = release.Extract(context.Background(), r.Manifest, r.Signature, r.Archive, key.Public().(ed25519.PublicKey), release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}, dest); e != nil {
		t.Fatal("verified extraction failed:", e)
	}
	out := map[string][]byte{}
	for _, f := range readManifest(t, r.Manifest).Files {
		b, e := os.ReadFile(filepath.Join(dest, filepath.FromSlash(f.Path)))
		if e != nil {
			t.Fatal(e)
		}
		out[f.Path] = b
	}
	return out
}

func TestSBOMAndNoticesAreSignedManifestEntriesAndDeterministic(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	m := readManifest(t, a.Manifest)
	got := extractVerified(t, o, a)
	covered := map[string]release.Entry{}
	for _, f := range m.Files {
		covered[f.Path] = f
	}
	for _, name := range names {
		path := "sbom/" + name + ".spdx.json"
		entry, ok := covered[path]
		if !ok || entry.SHA256 != digest(got[path]) || entry.Size != int64(len(got[path])) || entry.Mode != 0644 {
			t.Fatalf("SBOM %s not covered by signed manifest", path)
		}
	}
	if entry, ok := covered["THIRD_PARTY_NOTICES"]; !ok || entry.SHA256 != digest(got["THIRD_PARTY_NOTICES"]) {
		t.Fatal("notices not covered by signed manifest")
	}
	if covered["sbom/shapebox.spdx.json"].SHA256 == covered["sbom/control-plane.spdx.json"].SHA256 {
		t.Fatal("distinct binaries share an SBOM")
	}

	var doc spdxDocument
	if e = json.Unmarshal(got["sbom/control-plane.spdx.json"], &doc); e != nil {
		t.Fatal(e)
	}
	if doc.SPDXVersion != "SPDX-2.3" || doc.CreationInfo.Created != sbomCreated || !strings.HasSuffix(doc.DocumentNamespace, "/"+covered["bin/control-plane"].SHA256) {
		t.Fatalf("unexpected SBOM header %+v", doc)
	}
	var names1 []string
	for _, p := range doc.Packages {
		names1 = append(names1, p.Name)
	}
	joined := strings.Join(names1, ",")
	for _, want := range []string{"bin/control-plane", "go", "example.test/Dep", "@xterm/xterm", "@xterm/addon-fit", "noVNC", "pako"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("control-plane SBOM lacks %s: %s", want, joined)
		}
	}
	var vm spdxDocument
	json.Unmarshal(got["sbom/shapebox.spdx.json"], &vm)
	for _, p := range vm.Packages {
		if strings.Contains(p.Name, "xterm") || p.Name == "noVNC" {
			t.Fatal("vendored browser libraries listed for a binary that does not embed them")
		}
	}
	var depPackage *spdxPackage
	for i := range doc.Packages {
		if doc.Packages[i].Name == "example.test/Dep" {
			depPackage = &doc.Packages[i]
		}
	}
	if depPackage == nil || !strings.Contains(depPackage.SourceInfo, "h1:") || depPackage.ExternalRefs[0].Locator != "pkg:golang/example.test/dep@v1.0.0" {
		t.Fatalf("module package metadata missing: %+v", depPackage)
	}
	notices := string(got["THIRD_PARTY_NOTICES"])
	for _, want := range []string{"example.test/Dep v1.0.0", "go go1.27.3", "noVNC 9.9.9", "pako 1.0.3", "@xterm/xterm 1.0.0", "Recognized as: MIT", "Recognized as: BSD-3-Clause", "Recognized as: MPL-2.0"} {
		if !strings.Contains(notices, want) {
			t.Fatalf("notices lack %q", want)
		}
	}

	// A second build of the same inputs yields identical SBOM and notice bytes and a clean tree.
	o.OutputDir += "2"
	b, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	again := extractVerified(t, o, b)
	for path, data := range got {
		if !bytes.Equal(data, again[path]) {
			t.Fatalf("%s differs between identical builds", path)
		}
	}
}

func TestBuildRefusesMissingOrUnrecognizedLicense(t *testing.T) {
	for _, kind := range []string{"missing", "unrecognized", "tampered-cache", "missing-cache", "vendor-mismatch", "vendor-unlisted", "stdlib-license"} {
		t.Run(kind, func(t *testing.T) {
			o, run := fixture(t)
			root := filepath.Dir(o.Repository)
			dep := filepath.Join(root, "modcache", "example.test", "!dep@v1.0.0")
			switch kind {
			case "missing":
				os.Remove(filepath.Join(dep, "LICENSE"))
			case "unrecognized":
				os.WriteFile(filepath.Join(dep, "LICENSE"), []byte("all rights reserved\n"), 0600)
			case "tampered-cache":
				os.WriteFile(filepath.Join(dep, "dep.go"), []byte("package evil\n"), 0600)
			case "missing-cache":
				os.RemoveAll(dep)
			case "vendor-mismatch":
				os.WriteFile(filepath.Join(o.Repository, "internal", "httpapi", "vendor", "xterm.js"), []byte("changed"), 0600)
			case "vendor-unlisted":
				os.WriteFile(filepath.Join(o.Repository, "internal", "httpapi", "vendor", "novnc", "extra.js"), []byte("x"), 0600)
			case "stdlib-license":
				os.Remove(filepath.Join(root, "goroot", "LICENSE"))
			}
			_, e := build(context.Background(), o, run)
			var sc *SupplyChainError
			if e == nil || !errors.As(e, &sc) {
				t.Fatalf("build accepted unsafe supply-chain input: %v", e)
			}
			if _, st := os.Lstat(o.OutputDir); st == nil {
				t.Fatal("failed build left output directory")
			}
		})
	}
}

func TestBuildRefusesLocalReplacement(t *testing.T) {
	o, run := fixture(t)
	old := readBuildInfo
	defer func() { readBuildInfo = old }()
	readBuildInfo = func(path string) (*debug.BuildInfo, error) {
		bi, e := old(path)
		bi.Deps[0] = &debug.Module{Path: "example.test/Dep", Version: "v1.0.0", Replace: &debug.Module{Path: "../local"}}
		return bi, e
	}
	if _, e := build(context.Background(), o, run); e == nil {
		t.Fatal("local replacement accepted")
	}
}

func TestRecognizeLicense(t *testing.T) {
	for text, want := range map[string]string{
		"Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION": "Apache-2.0",
		fixtureLicense:   "MIT",
		fixtureGoLicense: "BSD-3-Clause",
		"Redistribution and use in source and binary forms, with or without modification, are permitted. Redistributions of source code must retain x. Redistributions in binary form must reproduce y.":                 "BSD-2-Clause",
		"Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted":                                                                                         "ISC",
		"Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.": "ISC",
		"Copyright me. All rights reserved.": "",
		"":                                   "",
	} {
		if got := recognizeLicense([]byte(text)); got != want {
			t.Fatalf("recognizeLicense(%q) = %q, want %q", text, got, want)
		}
	}
}

// A cached license and digest for an earlier binary only cover the same
// module bytes. The last executable must supply its own matching digest.
func TestBuildRefusesInconsistentLinkedModule(t *testing.T) {
	for _, tc := range []struct {
		name, sum string
		replaced  bool
	}{
		{"missing", "", false},
		{"different", "h1:other", false},
		{"replacement", "h1:other", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, run := fixture(t)
			old := readBuildInfo
			readBuildInfo = func(path string) (*debug.BuildInfo, error) {
				bi, err := old(path)
				if err == nil && filepath.Base(path) == "shapebox" {
					module := *bi.Deps[0]
					module.Sum = tc.sum
					bi.Deps[0] = &module
					if tc.replaced {
						bi.Deps[0] = &debug.Module{Path: "example.test/original", Version: "v1.0.0", Replace: &module}
					}
				}
				return bi, err
			}
			_, err := build(t.Context(), o, run)
			var sc *SupplyChainError
			if !errors.As(err, &sc) {
				t.Fatalf("inconsistent linked module: %v", err)
			}
			if _, err := os.Lstat(o.OutputDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed build left output")
			}
		})
	}
}
