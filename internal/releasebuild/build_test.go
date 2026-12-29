package releasebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/shapehost/shapebox/internal/release"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

const fixtureMain = "example.test/agents"
const fixtureLicense = "Permission is hereby granted, free of charge, to any person obtaining a copy of this software.\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND.\n"
const fixtureProjectLicense = "Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n"
const fixtureProjectNotice = "fixture project\nCopyright 2026 The fixture Authors\n"
const fixtureGoLicense = "Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:\nRedistributions of source code must retain the above copyright notice.\nRedistributions in binary form must reproduce the above copyright notice.\nNeither the name of Google LLC nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.\n"

// supplyFixture provides a fake module cache, GOROOT and vendored libraries whose hashes
// are consistent, so that SBOM/notice generation can run against the mocked toolchain.
type supplyFixture struct {
	cache, goroot string
	dep           *debug.Module
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func newSupplyFixture(t *testing.T, root, repo string) *supplyFixture {
	t.Helper()
	f := &supplyFixture{cache: filepath.Join(root, "modcache"), goroot: filepath.Join(root, "goroot")}
	writeTree(t, f.goroot, map[string]string{"LICENSE": fixtureGoLicense})
	dir := filepath.Join(f.cache, "example.test", "!dep@v1.0.0")
	writeTree(t, dir, map[string]string{"LICENSE": fixtureLicense, "dep.go": "package dep\n"})
	sum, e := dirHash1(dir, "example.test/Dep@v1.0.0/")
	if e != nil {
		t.Fatal(e)
	}
	f.dep = &debug.Module{Path: "example.test/Dep", Version: "v1.0.0", Sum: sum}
	vendor := filepath.Join(repo, "internal", "httpapi", "vendor")
	files := map[string]string{"xterm.js": "xterm", "xterm.css": "css", "xterm-LICENSE": fixtureLicense, "addon-fit.js": "fit", "addon-fit-LICENSE": fixtureLicense}
	writeTree(t, vendor, files)
	manifest := map[string]map[string]string{}
	for name, text := range files {
		pkg := "@xterm/xterm"
		if strings.HasPrefix(name, "addon") {
			pkg = "@xterm/addon-fit"
		}
		manifest[name] = map[string]string{"package": pkg, "version": "1.0.0", "source": name, "sha256": sha([]byte(text))}
	}
	raw, _ := json.Marshal(manifest)
	writeTree(t, vendor, map[string]string{"manifest.json": string(raw)})
	nv := map[string]string{"LICENSE.txt": "noVNC core files are licensed under the MPL 2.0.\n" + fixtureLicense, "core/rfb.js": "rfb", "vendor/pako/LICENSE": fixtureLicense, "vendor/pako/README.md": "https://github.com/nodeca/pako, based on pako version 1.0.3.\n"}
	writeTree(t, filepath.Join(vendor, "novnc"), nv)
	hashes := map[string]string{}
	for name, text := range nv {
		hashes[name] = sha([]byte(text))
	}
	prov, _ := json.Marshal(map[string]any{"project": "noVNC", "version": "1.7.0", "source": "https://github.com/novnc/noVNC/releases/tag/v1.7.0", "archive_url": "https://api.github.com/repos/novnc/noVNC/tarball/v1.7.0", "archive_sha256": strings.Repeat("c", 64), "files": hashes, "local_patches": []map[string]string{{"file": "core/rfb.js", "upstream_sha256": "c46dfefbf869eda0c6d06c5dd86c42e96fc8a77c125e91599a2cdf3841261564", "patched_sha256": hashes["core/rfb.js"], "description": "fixture patch"}}})
	writeTree(t, filepath.Join(vendor, "novnc"), map[string]string{"provenance.json": string(prov)})
	return f
}

func fixture(t *testing.T) (Options, runner) {
	t.Helper()
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.MkdirTemp(home, ".release-build-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	repo := filepath.Join(root, "repo")
	os.Mkdir(repo, 0700)
	repo, _ = filepath.EvalSymlinks(repo)
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module test\ngo 1.27.3\n"), 0600)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	kp := filepath.Join(root, "key")
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
	sf := newSupplyFixture(t, root, repo)
	for _, p := range packaged {
		writeTree(t, repo, map[string]string{p.Source: "# fixture " + p.Path + "\n"})
	}
	writeTree(t, repo, map[string]string{"LICENSE": fixtureProjectLicense, "NOTICE": fixtureProjectNotice})
	o := Options{Repository: repo, OutputDir: filepath.Join(root, "out"), Version: "v1.2.3", SigningKeyFile: kp}
	run := func(ctx context.Context, name string, args, env []string, dir string) ([]byte, error) {
		if name == "git" {
			switch args[0] {
			case "status", "ls-files":
				return nil, nil
			case "rev-parse":
				if args[1] == "--show-toplevel" {
					return []byte(repo + "\n"), nil
				}
				return []byte(strings.Repeat("a", 40)), nil
			}
		}
		if args[0] == "version" {
			return []byte("go version go1.27.3 linux/amd64\n"), nil
		}
		if args[0] == "env" {
			return json.Marshal(map[string]string{"GOMODCACHE": sf.cache, "GOROOT": sf.goroot})
		}
		if args[0] == "list" {
			out := "fmt\n" + fixtureMain + "/internal/x\n"
			if args[len(args)-1] == "./cmd/control-plane" {
				out += fixtureMain + "/internal/httpapi\n"
			}
			return []byte(out), nil
		}
		if args[0] == "build" {
			if !strings.Contains(strings.Join(env, "\n"), "CGO_ENABLED=0") {
				t.Fatal("missing deterministic env")
			}
			for i, a := range args {
				if a == "-o" {
					// The bytes name the package built, which is also the archive name.
					fixtureBuilt[args[i+1]] = args[len(args)-1]
					return nil, os.WriteFile(args[i+1], []byte("ELF-fixture-./cmd/"+filepath.Base(args[i+1])), 0700)
				}
			}
		}
		t.Fatal("unexpected command")
		return nil, nil
	}
	fixtureBuildInfo = func(path string) (*debug.BuildInfo, error) {
		// The build info names the package that was really built.
		pkg, ok := fixtureBuilt[path]
		if !ok {
			return nil, errors.New("fixture binary not built by the fake go build")
		}
		return &debug.BuildInfo{GoVersion: GoVersion, Path: fixtureMain + "/" + strings.TrimPrefix(pkg, "./"), Main: debug.Module{Path: fixtureMain, Version: "(devel)"}, Deps: []*debug.Module{sf.dep},
			Settings: []debug.BuildSetting{
				{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"},
				{Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"},
				{Key: "-compiler", Value: "gc"},
			}}, nil
	}
	old := readBuildInfo
	readBuildInfo = fixtureBuildInfo
	t.Cleanup(func() { readBuildInfo = old })
	return o, run
}

var fixtureBuildInfo func(string) (*debug.BuildInfo, error)

// fixtureBuilt maps each fake go build output path to the package it was asked to build.
var fixtureBuilt = map[string]string{}

func TestBuildDeterministicArchiveAndCompanion(t *testing.T) {
	o, run := fixture(t)
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	key, _, err := loadKey(o.SigningKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = release.Verify(context.Background(), a.Manifest, a.Signature, a.Archive, key.Public().(ed25519.PublicKey), release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal("builder/verifier incompatibility", err)
	}
	o.OutputDir += "2"
	b, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{a.Archive, b.Archive}, {a.Manifest, b.Manifest}, {a.Signature, b.Signature}, {a.Companion, b.Companion}} {
		x, _ := os.ReadFile(pair[0])
		y, _ := os.ReadFile(pair[1])
		if !bytes.Equal(x, y) {
			t.Fatal("non deterministic artifact")
		}
	}
	f, _ := os.Open(a.Archive)
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	want := []string{"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES", "bin/control-plane", "bin/control-plane-recovery", "bin/guest-agent", "bin/node-agent", "bin/shapebox", "sbom/control-plane-recovery.spdx.json", "sbom/control-plane.spdx.json", "sbom/guest-agent.spdx.json", "sbom/node-agent.spdx.json", "sbom/shapebox.spdx.json", "share/systemd/shapebox-control-plane-backup.service", "share/systemd/shapebox-control-plane-backup.timer", "share/systemd/shapebox-control-plane.service", "share/sysusers.d/shapebox-control-plane.conf"}
	for _, entry := range want {
		h, e := tr.Next()
		if e != nil {
			t.Fatal(e)
		}
		mode := int64(0644)
		if strings.HasPrefix(entry, "bin/") {
			mode = 0755
		}
		if h.Name != entry || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Mode != mode || h.Uid != 0 || h.Gid != 0 || h.ModTime.Unix() != 0 || h.Uname != "" || h.Gname != "" || len(h.PAXRecords) != 0 {
			t.Fatal("archive metadata mismatch")
		}
		data, _ := io.ReadAll(tr)
		if strings.HasPrefix(entry, "share/") && !strings.HasPrefix(string(data), "# fixture "+entry) {
			t.Fatal("packaged file content mismatch")
		}
		if entry == "LICENSE" && string(data) != fixtureProjectLicense || entry == "NOTICE" && string(data) != fixtureProjectNotice {
			t.Fatal("project licence file content mismatch")
		}
		if entry == "bin/shapebox" {
			// The CLI is built from cmd/shapebox and ships as bin/shapebox (format 4, R5).
			n := 0
			for out, pkg := range fixtureBuilt {
				if strings.HasSuffix(out, "/bin/shapebox") {
					if n++; pkg != "./cmd/shapebox" {
						t.Fatalf("bin/shapebox built from %q, want ./cmd/shapebox", pkg)
					}
				}
			}
			if n == 0 {
				t.Fatal("bin/shapebox was not built")
			}
			comp, _ := os.ReadFile(a.Companion)
			if !bytes.Equal(data, comp) {
				t.Fatal("companion mismatch")
			}
		}
	}
	if _, e = tr.Next(); e != io.EOF {
		t.Fatal("extra archive entry")
	}
	sig, _ := os.ReadFile(a.Signature)
	if len(sig) != 64 {
		t.Fatal("signature format")
	}
}
func TestBuildReviewedCandidate(t *testing.T) {
	o, run := fixture(t)
	ctx := t.Context()
	first, err := build(ctx, o, run)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := loadKey(o.SigningKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	public := key.Public().(ed25519.PublicKey)
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64"}
	m, err := release.Verify(ctx, first.Manifest, first.Signature, first.Archive, public, want)
	if err != nil {
		t.Fatal(err)
	}
	o.ExpectedSourceCommit, o.ExpectedArchiveSHA256, o.ExpectedKeyID = m.SourceCommit, m.Archive.SHA256, m.KeyID
	o.OutputDir += "-reviewed"
	second, err := build(ctx, o, run)
	if err != nil {
		t.Fatal(err)
	}
	got, err := release.Verify(ctx, second.Manifest, second.Signature, second.Archive, public, want)
	if err != nil || got.SourceCommit != m.SourceCommit || got.Archive != m.Archive || got.KeyID != m.KeyID {
		t.Fatal("reviewed release did not verify", err)
	}
	for _, name := range []string{"commit", "archive before key", "publisher"} {
		t.Run(name, func(t *testing.T) {
			candidate := o
			candidate.OutputDir += "-rejected"
			var reason string
			switch name {
			case "commit":
				candidate.ExpectedSourceCommit = strings.Repeat("b", 40)
				reason = "release source differs from review"
			case "archive before key":
				candidate.ExpectedArchiveSHA256 = strings.Repeat("c", 64)
				// An existing but invalid key would fail first if opened early.
				candidate.SigningKeyFile += "-invalid"
				if err := os.WriteFile(candidate.SigningKeyFile, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
				reason = "release archive differs from review"
			case "publisher":
				_, other, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				der, err := x509.MarshalPKCS8PrivateKey(other)
				if err != nil {
					t.Fatal(err)
				}
				candidate.SigningKeyFile += "-other"
				if err := os.WriteFile(candidate.SigningKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
					t.Fatal(err)
				}
				reason = "release publisher differs from review"
			}
			result, err := build(ctx, candidate, run)
			if err == nil || err.Error() != reason || result != (Result{}) {
				t.Fatal("expected refusal without publication", err)
			}
			if _, err := os.Lstat(candidate.OutputDir); !os.IsNotExist(err) {
				t.Fatal("rejected output remains", err)
			}
		})
	}
}

func TestBuildRequiresCompleteReviewPins(t *testing.T) {
	o := Options{Version: "v1.2.3", ExpectedSourceCommit: strings.Repeat("a", 40),
		ExpectedArchiveSHA256: strings.Repeat("b", 64), ExpectedKeyID: strings.Repeat("c", 64)}
	noRun := func(context.Context, string, []string, []string, string) ([]byte, error) {
		t.Fatal("invalid review pins reached a subprocess")
		return nil, nil
	}
	for _, field := range []*string{&o.ExpectedSourceCommit, &o.ExpectedArchiveSHA256, &o.ExpectedKeyID} {
		original := *field
		for _, bad := range []string{"", original[1:], original + "0", strings.ToUpper(original), strings.Repeat("0", len(original)), "z" + original[1:]} {
			*field = bad
			if _, err := build(t.Context(), o, noRun); err == nil || err.Error() != "invalid or incomplete release review pins" {
				t.Fatalf("invalid review pin %q: %v", bad, err)
			}
		}
		*field = original
	}
}

func TestBuildRejectsDirtySourceAndUnsafeInputs(t *testing.T) {
	for _, kind := range []string{"dirty", "source-output", "source-key", "public-key", "wrong-go", "existing-output", "changed-head"} {
		t.Run(kind, func(t *testing.T) {
			o, base := fixture(t)
			run := base
			switch kind {
			case "dirty":
				run = func(c context.Context, n string, a, e []string, d string) ([]byte, error) {
					if n == "git" && a[0] == "status" {
						return []byte("?? unknown.go\n"), nil
					}
					return base(c, n, a, e, d)
				}
			case "source-output":
				o.OutputDir = filepath.Join(o.Repository, "out")
			case "source-key":
				b, _ := os.ReadFile(o.SigningKeyFile)
				o.SigningKeyFile = filepath.Join(o.Repository, "key")
				os.WriteFile(o.SigningKeyFile, b, 0600)
			case "public-key":
				os.Chmod(o.SigningKeyFile, 0644)
			case "existing-output":
				os.Mkdir(o.OutputDir, 0700)
			case "wrong-go":
				run = func(c context.Context, n string, a, e []string, d string) ([]byte, error) {
					if a[0] == "version" {
						return []byte("go version go1.27.4 linux/amd64"), nil
					}
					return base(c, n, a, e, d)
				}
			case "changed-head":
				reads := 0
				run = func(c context.Context, n string, a, e []string, d string) ([]byte, error) {
					if n == "git" && a[0] == "rev-parse" && a[1] == "HEAD" {
						reads++
						if reads > 1 {
							return []byte(strings.Repeat("b", 40)), nil
						}
					}
					return base(c, n, a, e, d)
				}
			}
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("unsafe build accepted")
			}
		})
	}
}
func TestKeyRejectsNonPKCS8AndMultipleBlocks(t *testing.T) {
	o, _ := fixture(t)
	valid, _ := os.ReadFile(o.SigningKeyFile)
	for _, raw := range [][]byte{[]byte("secret invalid key"), append(append([]byte{}, valid...), valid...)} {
		os.WriteFile(o.SigningKeyFile, raw, 0600)
		if _, _, e := loadKey(o.SigningKeyFile); e == nil || strings.Contains(e.Error(), "secret invalid key") {
			t.Fatal("key accepted or disclosed")
		}
	}
}

func TestIgnoredSourceIsNotClean(t *testing.T) {
	o, _ := fixture(t)
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "release-test@example.test"}, {"config", "user.name", "Release test"}, {"add", "go.mod"}, {"commit", "-qm", "fixture"}} {
		if _, e := command(context.Background(), "git", args, gitEnvironment(), o.Repository); e != nil {
			t.Fatal("git fixture failed")
		}
	}
	os.WriteFile(filepath.Join(o.Repository, ".gitignore"), []byte("ignored.go\n"), 0600)
	for _, args := range [][]string{{"add", ".gitignore"}, {"commit", "-qm", "ignore fixture"}} {
		if _, e := command(context.Background(), "git", args, gitEnvironment(), o.Repository); e != nil {
			t.Fatal("git fixture failed")
		}
	}
	os.WriteFile(filepath.Join(o.Repository, "ignored.go"), []byte("package injected\n"), 0600)
	if _, e := cleanHead(context.Background(), command, o.Repository); e == nil {
		t.Fatal("ignored source admitted")
	}
	os.Remove(filepath.Join(o.Repository, "ignored.go"))
	if _, e := command(context.Background(), "git", []string{"update-index", "--assume-unchanged", "go.mod"}, gitEnvironment(), o.Repository); e != nil {
		t.Fatal("index fixture failed")
	}
	os.WriteFile(filepath.Join(o.Repository, "go.mod"), []byte("module changed\ngo 1.27.3\n"), 0600)
	if _, e := cleanHead(context.Background(), command, o.Repository); e == nil {
		t.Fatal("hidden index modification admitted")
	}

}
func TestOutputParentAndSigningKeyAncestorsProtected(t *testing.T) {
	for _, kind := range []string{"writable", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			o, run := fixture(t)
			parent := filepath.Join(filepath.Dir(o.Repository), "parent")
			os.Mkdir(parent, 0700)
			if kind == "writable" {
				os.Chmod(parent, 0777)
			} else {
				target := parent
				parent += "-link"
				os.Symlink(target, parent)
			}
			o.OutputDir = filepath.Join(parent, "out")
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("unsafe output ancestor accepted")
			}
		})
	}
	o, _ := fixture(t)
	link := filepath.Join(filepath.Dir(o.Repository), "key-link")
	os.Symlink(o.SigningKeyFile, link)
	if _, _, e := loadKey(link); e == nil {
		t.Fatal("signing key symlink accepted")
	}
}
