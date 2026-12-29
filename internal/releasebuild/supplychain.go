package releasebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Supply-chain evidence (SBOMs and third-party notices) is derived only from
// the build info embedded in the binaries just built, the Go module cache
// (verified against the embedded go.sum hashes), the Go toolchain's own
// license, and the provenance files of the vendored browser libraries (verified
// against the files actually present in the clean checkout).

// SupplyChainError carries a non-secret, operator-actionable reason that SBOM or
// notice generation refused to continue.
type SupplyChainError struct{ Reason string }

func (e *SupplyChainError) Error() string { return "supply-chain evidence: " + e.Reason }
func scFail(format string, args ...any) error {
	return &SupplyChainError{Reason: fmt.Sprintf(format, args...)}
}

const (
	kindModule   = "go-module"
	kindStdlib   = "go-stdlib"
	kindVendored = "vendored-js"
	maxLicense   = 1 << 20
)

type licenseFile struct {
	Name string
	Text []byte
	// ID is the recognized SPDX identifier, empty for files that are carried
	// verbatim but do not by themselves satisfy the license requirement (NOTICE).
	ID string
}

// component is one third-party unit linked into or embedded in a binary.
type component struct {
	Kind     string
	Name     string
	Version  string
	Sum      string // Go module h1 hash for go-module components
	Source   string // upstream location when recorded by provenance
	Comment  string
	PURL     string
	Declared string         // SPDX licence the provenance declares for the whole component, or empty
	Files    []vendoredFile // shipped files for vendored components
	Licenses []licenseFile
	Binaries []string
}

type vendoredFile struct{ Path, SHA256 string }

func (c *component) key() string { return c.Kind + "\x00" + c.Name + "\x00" + c.Version }
func (c *component) licenseIDs() []string {
	seen := map[string]bool{}
	var ids []string
	for _, l := range c.Licenses {
		if l.ID != "" && !seen[l.ID] {
			seen[l.ID] = true
			ids = append(ids, l.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

// ---- license recognition -------------------------------------------------

var whitespace = regexp.MustCompile(`\s+`)

// recognizeLicense identifies well-known license texts by fingerprint. This is a
// heuristic recognizer used to refuse unlicensed modules, not legal review.
func recognizeLicense(text []byte) string {
	t := strings.ToLower(whitespace.ReplaceAllString(string(text), " "))
	has := func(parts ...string) bool {
		for _, p := range parts {
			if !strings.Contains(t, p) {
				return false
			}
		}
		return true
	}
	switch {
	case has("apache license", "version 2.0, january 2004", "terms and conditions for use, reproduction, and distribution"):
		return "Apache-2.0"
	case has("mozilla public license version 2.0") && has("1. definitions"):
		return "MPL-2.0"
	case has("permission is hereby granted, free of charge, to any person obtaining a copy", "the software is provided \"as is\""):
		return "MIT"
	case has("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee") || has("permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies"):
		return "ISC"
	case has("redistribution and use in source and binary forms, with or without modification, are permitted", "redistributions of source code must retain", "redistributions in binary form must reproduce"):
		if has("neither the name", "endorse or promote") || has("the names of its contributors may not be used") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	case has("this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	}
	return ""
}

var licenseName = regexp.MustCompile(`(?i)^(licen[sc]e|copying|unlicense)([-_.].*)?$`)
var noticeName = regexp.MustCompile(`(?i)^notice([-_.].*)?$`)

// readLicenseFiles reads regular, non-symlink root license/notice files from dir.
func readLicenseFiles(dir string) ([]licenseFile, error) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	var out []licenseFile
	for _, entry := range entries {
		name := entry.Name()
		isLicense, isNotice := licenseName.MatchString(name), noticeName.MatchString(name)
		if !entry.Type().IsRegular() || !isLicense && !isNotice {
			continue
		}
		f, e := os.Open(filepath.Join(dir, name))
		if e != nil {
			return nil, e
		}
		text, e := io.ReadAll(io.LimitReader(f, maxLicense+1))
		f.Close()
		if e != nil || len(text) > maxLicense {
			return nil, errors.New("license file unreadable or too large")
		}
		lf := licenseFile{Name: name, Text: text}
		if isLicense {
			lf.ID = recognizeLicense(text)
		}
		out = append(out, lf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func requireRecognized(c *component, files []licenseFile) error {
	for _, f := range files {
		if f.ID != "" {
			c.Licenses = files
			return nil
		}
	}
	return scFail("%s %s has no recognizable license file", c.Name, c.Version)
}

// ---- Go modules ----------------------------------------------------------

func escapeModule(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// dirHash1 reproduces golang.org/x/mod/sumdb/dirhash.Hash1 over an extracted module directory.
func dirHash1(dir, prefix string) (string, error) {
	var names []string
	files := map[string]string{}
	e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("non-regular file in module")
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		name := prefix + filepath.ToSlash(rel)
		names = append(names, name)
		files[name] = p
		return nil
	})
	if e != nil {
		return "", e
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		f, e := os.Open(files[name])
		if e != nil {
			return "", e
		}
		fh := sha256.New()
		_, e = io.Copy(fh, f)
		f.Close()
		if e != nil {
			return "", e
		}
		fmt.Fprintf(h, "%x  %s\n", fh.Sum(nil), name)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

type goEnv struct{ GOMODCACHE, GOROOT string }

func readGoEnv(ctx context.Context, run runner, goBinary string, env []string, repo string) (goEnv, error) {
	out, e := run(ctx, goBinary, []string{"env", "-json", "GOMODCACHE", "GOROOT"}, env, repo)
	var g goEnv
	if e != nil || json.Unmarshal(out, &g) != nil || !filepath.IsAbs(g.GOMODCACHE) || !filepath.IsAbs(g.GOROOT) {
		return g, scFail("Go environment (GOMODCACHE/GOROOT) unavailable")
	}
	return g, nil
}

func moduleComponent(ge goEnv, path, version, sum string) (*component, error) {
	if sum == "" || version == "" || version == "(devel)" {
		return nil, scFail("linked module %s has no recorded version/sum", path)
	}
	dir := filepath.Join(ge.GOMODCACHE, filepath.FromSlash(escapeModule(path))+"@"+escapeModule(version))
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return nil, scFail("module cache directory for %s %s is unavailable", path, version)
	}
	got, e := dirHash1(dir, path+"@"+version+"/")
	if e != nil || got != sum {
		return nil, scFail("module cache content for %s %s does not match its recorded h1 sum", path, version)
	}
	c := &component{Kind: kindModule, Name: path, Version: version, Sum: sum, PURL: "pkg:golang/" + strings.ToLower(path) + "@" + escapePURLVersion(version)}
	files, e := readLicenseFiles(dir)
	if e != nil {
		return nil, scFail("license files of %s %s unreadable", path, version)
	}
	if e = requireRecognized(c, files); e != nil {
		return nil, e
	}
	return c, nil
}

func escapePURLVersion(v string) string {
	return strings.NewReplacer("+", "%2B", "!", "%21").Replace(v)
}

func stdlibComponent(ge goEnv, goVersion string) (*component, error) {
	c := &component{Kind: kindStdlib, Name: "go", Version: goVersion, Source: "https://go.dev/dl/", PURL: "pkg:golang/stdlib@" + escapePURLVersion(goVersion)}
	text, e := os.ReadFile(filepath.Join(ge.GOROOT, "LICENSE"))
	if e != nil || len(text) > maxLicense {
		return nil, scFail("Go toolchain license file unavailable")
	}
	if e = requireRecognized(c, []licenseFile{{Name: "LICENSE", Text: text, ID: recognizeLicense(text)}}); e != nil {
		return nil, e
	}
	return c, nil
}

// ---- vendored browser libraries -----------------------------------------

type vendorEntry struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Source  string `json:"source"`
	SHA256  string `json:"sha256"`
}
type novncProvenance struct {
	Project       string            `json:"project"`
	Version       string            `json:"version"`
	Source        string            `json:"source"`
	ArchiveURL    string            `json:"archive_url"`
	ArchiveSHA256 string            `json:"archive_sha256"`
	Files         map[string]string `json:"files"`
	LocalPatches  []struct {
		File           string `json:"file"`
		UpstreamSHA256 string `json:"upstream_sha256"`
		PatchedSHA256  string `json:"patched_sha256"`
		Description    string `json:"description"`
	} `json:"local_patches"`
}

func readExact(path string) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 64<<20 {
		return nil, errors.New("not a regular bounded file")
	}
	return os.ReadFile(path)
}
func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func strictJSON(b []byte, v any) error {
	return jsonv2.Unmarshal(b, v, jsonv2.RejectUnknownMembers(true))
}

// listFiles returns slash-relative regular files below dir, refusing anything else.
func listFiles(dir string) (map[string]bool, error) {
	out := map[string]bool{}
	e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("non-regular vendored file")
		}
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = true
		return nil
	})
	return out, e
}

// Match the reviewed source records checked by scripts/lab/release_source_notices.py.
const maxBrowserVersionBytes = 64 << 10

// Review the version, release source and local patch together with the
// independent source comparison before upgrading the browser client.
const noVNCVersion = "1.7.0"
const noVNCUpstreamRFB = "c46dfefbf869eda0c6d06c5dd86c42e96fc8a77c125e91599a2cdf3841261564"
const noVNCArchiveURL = "https://api.github.com/repos/novnc/noVNC/tarball/v" + noVNCVersion
const noVNCSource = "https://github.com/novnc/noVNC/releases/tag/v" + noVNCVersion

var xtermFiles = map[string]string{
	"xterm.js": "@xterm/xterm", "xterm.css": "@xterm/xterm", "xterm-LICENSE": "@xterm/xterm",
	"addon-fit.js": "@xterm/addon-fit", "addon-fit-LICENSE": "@xterm/addon-fit",
}
var xtermVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var pakoVersion = regexp.MustCompile(`(?m)^https://github\.com/nodeca/pako, based on pako version ([0-9]+\.[0-9]+\.[0-9]+)\.$`)

// vendoredComponents reads and verifies the vendored xterm.js/addon-fit and noVNC/pako provenance.
func vendoredComponents(repo string) ([]*component, error) {
	root := filepath.Join(repo, "internal", "httpapi", "vendor")
	fail := func(what string) ([]*component, error) { return nil, scFail("vendored library provenance: %s", what) }
	raw, e := readExact(filepath.Join(root, "manifest.json"))
	var manifest map[string]vendorEntry
	if e != nil || len(raw) > maxBrowserVersionBytes || strictJSON(raw, &manifest) != nil || len(manifest) != len(xtermFiles) {
		return fail("manifest.json unreadable")
	}
	present, e := listFiles(root)
	if e != nil {
		return fail("vendor directory unreadable")
	}
	covered := map[string]bool{"manifest.json": true}
	byPackage := map[string]*component{}
	var order []string
	names := make([]string, 0, len(manifest))
	for n := range manifest {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		entry := manifest[name]
		if pkg, ok := xtermFiles[name]; !ok || entry.Package != pkg || !xtermVersion.MatchString(entry.Version) {
			return fail("unexpected xterm file, package or version")
		}
		if !present[name] || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(entry.SHA256) {
			return fail("manifest entry " + name + " is invalid or missing")
		}
		data, e := readExact(filepath.Join(root, name))
		if e != nil || sha(data) != entry.SHA256 {
			return fail("file " + name + " does not match manifest.json")
		}
		covered[name] = true
		c := byPackage[entry.Package]
		if c == nil {
			c = &component{Kind: kindVendored, Name: entry.Package, Version: entry.Version, Source: "https://www.npmjs.com/package/" + entry.Package + "/v/" + entry.Version, PURL: "pkg:npm/" + strings.Replace(entry.Package, "@", "%40", 1) + "@" + entry.Version}
			byPackage[entry.Package] = c
			order = append(order, entry.Package)
		} else if c.Version != entry.Version {
			return fail("inconsistent versions for " + entry.Package)
		}
		c.Files = append(c.Files, vendoredFile{Path: "internal/httpapi/vendor/" + name, SHA256: entry.SHA256})
		if strings.HasSuffix(name, "LICENSE") {
			c.Licenses = append(c.Licenses, licenseFile{Name: name, Text: data, ID: recognizeLicense(data)})
		}
	}
	var out []*component
	for _, p := range order {
		c := byPackage[p]
		if e := requireRecognized(c, c.Licenses); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	// noVNC and its bundled pako.
	raw, e = readExact(filepath.Join(root, "novnc", "provenance.json"))
	var prov novncProvenance
	if e != nil || strictJSON(raw, &prov) != nil || prov.Project != "noVNC" || prov.Version != noVNCVersion || prov.Source != noVNCSource ||
		prov.ArchiveURL != noVNCArchiveURL || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(prov.ArchiveSHA256) {
		return fail("novnc/provenance.json unreadable or invalid")
	}
	for p := range present {
		if strings.HasPrefix(p, "novnc/") && p != "novnc/provenance.json" {
			if _, ok := prov.Files[strings.TrimPrefix(p, "novnc/")]; !ok {
				return fail("unlisted noVNC file " + p)
			}
		}
	}
	novnc := &component{Kind: kindVendored, Name: "noVNC", Version: prov.Version, Source: prov.Source, PURL: "pkg:github/novnc/novnc@" + prov.Version}
	novnc.Comment = "Upstream release archive SHA-256 " + prov.ArchiveSHA256 + "."
	if len(prov.LocalPatches) != 1 {
		return fail("expected one reviewed noVNC patch")
	}
	patch := prov.LocalPatches[0]
	if patch.File != "core/rfb.js" || strings.TrimSpace(patch.Description) == "" ||
		patch.UpstreamSHA256 != noVNCUpstreamRFB || patch.PatchedSHA256 == patch.UpstreamSHA256 ||
		patch.PatchedSHA256 == "" || patch.PatchedSHA256 != prov.Files[patch.File] {
		return fail("noVNC patch differs from the reviewed scope or shipped file")
	}
	novnc.Comment += " Local patch to " + patch.File + ": " + patch.Description
	pako := &component{Kind: kindVendored, Name: "pako", Source: "https://github.com/nodeca/pako", Comment: "ES6-module translation bundled inside noVNC at vendor/pako."}
	relNames := make([]string, 0, len(prov.Files))
	for n := range prov.Files {
		// Match the exact slash path before Join can normalize aliases.
		// The provenance record itself is metadata, never a payload.
		if n == "provenance.json" || !present["novnc/"+n] {
			return fail("noVNC provenance names an unknown payload")
		}
		relNames = append(relNames, n)
	}
	sort.Strings(relNames)
	for _, rel := range relNames {
		want := prov.Files[rel]
		data, e := readExact(filepath.Join(root, "novnc", filepath.FromSlash(rel)))
		if e != nil || sha(data) != want {
			return fail("file novnc/" + rel + " does not match provenance.json")
		}
		target := novnc
		if strings.HasPrefix(rel, "vendor/pako/") {
			target = pako
			if rel == "vendor/pako/README.md" {
				if len(data) > maxBrowserVersionBytes || !utf8.Valid(data) || bytes.Count(data, []byte("based on pako version")) != 1 {
					return fail("invalid or ambiguous pako version source")
				}
				if m := pakoVersion.FindSubmatch(data); m != nil {
					pako.Version = string(m[1])
				}
			}
		}
		target.Files = append(target.Files, vendoredFile{Path: "internal/httpapi/vendor/novnc/" + rel, SHA256: want})
		if rel == "LICENSE.txt" || rel == "vendor/pako/LICENSE" {
			id := recognizeLicense(data)
			if rel == "LICENSE.txt" {
				// The noVNC license file aggregates MPL-2.0 core terms with permissive
				// terms for non-core files; it is carried verbatim.
				if bytes.Contains(data, []byte("MPL 2.0")) {
					id = "MPL-2.0"
				}
			}
			target.Licenses = append(target.Licenses, licenseFile{Name: rel, Text: data, ID: id})
		}
	}
	// The embedded noVNC core JavaScript is MPL-2.0 (NOTICE); it is declared only when
	// its licence file was recognized as such.
	if ids := novnc.licenseIDs(); len(ids) == 1 && ids[0] == "MPL-2.0" {
		novnc.Declared = "MPL-2.0"
	}
	if pako.Version == "" {
		return fail("pako version not recorded")
	}
	pako.PURL = "pkg:npm/pako@" + pako.Version
	for _, c := range []*component{novnc, pako} {
		if e := requireRecognized(c, c.Licenses); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	for p := range present {
		if !covered[p] && !strings.HasPrefix(p, "novnc/") {
			return fail("unlisted vendored file " + p)
		}
	}
	return out, nil
}
