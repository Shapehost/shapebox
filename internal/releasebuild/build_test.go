package releasebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"github.com/ccycv/agents-cloud/internal/release"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
		if args[0] == "build" {
			if !strings.Contains(strings.Join(env, "\n"), "CGO_ENABLED=0") {
				t.Fatal("missing deterministic env")
			}
			for i, a := range args {
				if a == "-o" {
					return nil, os.WriteFile(args[i+1], []byte("ELF-fixture-"+args[len(args)-1]), 0700)
				}
			}
		}
		t.Fatal("unexpected command")
		return nil, nil
	}
	return o, run
}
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
	for _, name := range names {
		h, e := tr.Next()
		if e != nil {
			t.Fatal(e)
		}
		if h.Name != "bin/"+name || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Mode != 0755 || h.Uid != 0 || h.Gid != 0 || h.ModTime.Unix() != 0 || h.Uname != "" || h.Gname != "" || len(h.PAXRecords) != 0 {
			t.Fatal("archive metadata mismatch")
		}
		data, _ := io.ReadAll(tr)
		if name == "vmctl" {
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
