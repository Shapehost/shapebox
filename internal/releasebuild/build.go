// Package releasebuild creates deterministic release archives from clean source.
package releasebuild

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"

	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

const GoVersion = "go1.27.3"

// names lists every shipped binary, in archive order, each built from cmd/<name>.
// control-plane-recovery is the operator backup/restore tool for a whole control plane.
var names = []string{"control-plane", "control-plane-recovery", "guest-agent", "node-agent", "shapebox"}

// packagedFile is a reviewed, tracked non-executable file shipped verbatim in the
// archive. Source paths are relative to the clean repository root.
type packagedFile struct{ Source, Path string }

// packaged lists the reviewed service definitions shipped beside the binaries. They are
// ordinary signed-manifest entries; installing them is an explicit operator step.
var packaged = []packagedFile{
	{"packaging/systemd/shapebox-control-plane.service", "share/systemd/shapebox-control-plane.service"},
	{"packaging/systemd/shapebox-control-plane-backup.service", "share/systemd/shapebox-control-plane-backup.service"},
	{"packaging/systemd/shapebox-control-plane-backup.timer", "share/systemd/shapebox-control-plane-backup.timer"},
	{"packaging/sysusers.d/shapebox-control-plane.conf", "share/sysusers.d/shapebox-control-plane.conf"},
}

// maxPackagedBytes bounds one packaged text file.
const maxPackagedBytes = 64 << 10

// Options.Compat names a tracked, repository-relative compatibility declaration
// (compat.go). Empty ships no share/shapebox/compat.json.
// Options.ManifestFormat selects the signed manifest format. The only one is
// release.Format (4, rename slice R5): product shapebox, domain
// shapebox/release-manifest/v1, with the per-binary SBOMs and LICENSE, NOTICE and
// THIRD_PARTY_NOTICES required. 0 means release.Format. Formats 1-3 (agents-cloud
// releases) are refused: build them with release-build at a pre-rename commit. A
// format-4 release needs scripts/release/verify-bootstrap-v4.py; the pinned
// verify-bootstrap.py and verify-bootstrap-v3.py accept only formats 1-3.
type Options struct {
	Repository, OutputDir, Version, SigningKeyFile, GoBinary, Compat string
	ManifestFormat                                                   int

	// Supply all three independent review pins or leave all three empty.
	ExpectedSourceCommit, ExpectedArchiveSHA256, ExpectedKeyID string
}

func validReviewPin(value string, length int) bool {
	if len(value) != length || value == strings.Repeat("0", length) {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type Result struct{ Archive, Manifest, Signature, Companion string }
type runner func(context.Context, string, []string, []string, string) ([]byte, error)

// readBuildInfo reads the module build info embedded in a built executable. Tests replace it
// because their fixture executables are not real Go binaries.
var readBuildInfo = func(path string) (*debug.BuildInfo, error) { return buildinfo.ReadFile(path) }

func command(ctx context.Context, name string, args, env []string, dir string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = env
	out, e := c.Output()
	if e != nil {
		return nil, errors.New("release subprocess failed")
	}
	return out, nil
}
func Build(ctx context.Context, o Options) (Result, error) { return build(ctx, o, command) }
func fail(message string) (Result, error)                  { return Result{}, errors.New(message) }
func inside(root, path string) bool {
	r, e := filepath.Rel(root, path)
	return e == nil && (r == "." || r != ".." && !strings.HasPrefix(r, ".."+string(os.PathSeparator)))
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func cleanHead(ctx context.Context, run runner, repo string) (string, error) {
	env := gitEnvironment()
	v, e := run(ctx, "git", []string{"status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching"}, env, repo)
	if e != nil || len(v) != 0 {
		return "", errors.New("release source must be clean")
	}
	flags, e := run(ctx, "git", []string{"ls-files", "-v", "-z"}, env, repo)
	if e != nil {
		return "", errors.New("source index unavailable")
	}
	for _, entry := range strings.Split(string(flags), "\x00") {
		if entry != "" && (entry[0] == 'S' || entry[0] >= 'a' && entry[0] <= 'z') {
			return "", errors.New("source index hides working tree changes")
		}
	}
	v, e = run(ctx, "git", []string{"rev-parse", "HEAD"}, env, repo)
	head := strings.TrimSpace(string(v))
	if e != nil || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(head) {
		return "", errors.New("invalid release source revision")
	}
	return head, nil
}
func loadKey(path string) (ed25519.PrivateKey, string, error) {
	key, e := release.ReadSigningKey(path)
	if e != nil {
		return nil, "", errors.New("protected signing key rejected")
	}
	return key, release.KeyID(key.Public().(ed25519.PublicKey)), nil
}
func protectedDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("invalid directory")
	}
	for p := path; ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil {
			return errors.New("directory unavailable")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 || !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
			return errors.New("unprotected directory")
		}
		if p == "/" {
			break
		}
	}
	return nil
}
func gitEnvironment() []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GIT") {
			env = append(env, v)
		}
	}
	return env
}
func goEnvironment() []string {
	env := []string{}
	for _, v := range os.Environ() {
		k, _, _ := strings.Cut(v, "=")
		if strings.HasPrefix(k, "GO") || strings.HasPrefix(k, "CGO") || k == "SOURCE_DATE_EPOCH" {
			continue
		}
		env = append(env, v)
	}
	return append(env, "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "SOURCE_DATE_EPOCH=0")
}
func build(ctx context.Context, o Options, run runner) (result Result, err error) {
	reviewed := o.ExpectedSourceCommit != "" || o.ExpectedArchiveSHA256 != "" || o.ExpectedKeyID != ""
	if reviewed && (!validReviewPin(o.ExpectedSourceCommit, 40) || !validReviewPin(o.ExpectedArchiveSHA256, 64) || !validReviewPin(o.ExpectedKeyID, 64)) {
		return fail("invalid or incomplete release review pins")
	}
	if len(o.Version) > 128 || !regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`).MatchString(o.Version) {
		return fail("invalid release version")
	}
	// 0 is the default. Formats 1-3 are pre-rename releases: build one with
	// release-build at a pre-rename commit. Every manifest is signed as
	// release.Format.
	switch o.ManifestFormat {
	case 0, release.Format:
	default:
		return fail("unsupported manifest format")
	}
	repo, e := filepath.Abs(o.Repository)
	if e != nil {
		return fail("invalid source path")
	}
	repo, e = filepath.EvalSymlinks(repo)
	if e != nil {
		return fail("source unavailable")
	}
	top, e := run(ctx, "git", []string{"rev-parse", "--show-toplevel"}, gitEnvironment(), repo)
	if e != nil || strings.TrimSpace(string(top)) != repo {
		return fail("repository root required")
	}
	head, e := cleanHead(ctx, run, repo)
	if e != nil {
		return Result{}, e
	}
	if reviewed && head != o.ExpectedSourceCommit {
		return fail("release source differs from review")
	}
	output, e := filepath.Abs(o.OutputDir)
	if e != nil || o.OutputDir == "" {
		return fail("invalid output directory")
	}
	parent := filepath.Dir(output)
	e = protectedDirectory(parent)
	if e != nil {
		return fail("protected output parent required")
	}
	output = filepath.Join(parent, filepath.Base(output))
	if inside(repo, output) {
		return fail("output must be outside source checkout")
	}
	keyPath, e := filepath.Abs(o.SigningKeyFile)
	if e != nil {
		return fail("invalid signing key path")
	}
	resolved, e := filepath.EvalSymlinks(keyPath)
	if e != nil || inside(repo, resolved) || inside(output, resolved) {
		return fail("signing key must be outside checkout and output")
	}
	// Without a reviewed publisher pin, keep the original signer fixed
	// across the build. With one, wait for the candidate digest first.
	var key ed25519.PrivateKey
	var keyID string
	if !reviewed {
		key, keyID, e = loadKey(keyPath)
		if e != nil {
			return Result{}, e
		}
		defer clear(key)
	}
	goBinary := o.GoBinary
	if goBinary == "" {
		goBinary = "go"
	}
	env := goEnvironment()
	v, e := run(ctx, goBinary, []string{"version"}, env, repo)
	if e != nil || len(strings.Fields(string(v))) != 4 || strings.Fields(string(v))[2] != GoVersion {
		return fail("exact Go 1.27.3 toolchain required")
	}
	mod, e := os.ReadFile(filepath.Join(repo, "go.mod"))
	if e != nil || !regexp.MustCompile(`(?m)^go 1\.27\.3$`).Match(mod) {
		return fail("source toolchain pin mismatch")
	}
	if e = os.Mkdir(output, 0700); e != nil {
		return fail("output directory must be new")
	}
	ownedOutput, e := os.Lstat(output)
	if e != nil {
		return fail("output identity unavailable")
	}
	success := false
	defer func() {
		if !success {
			if current, e := os.Lstat(output); e == nil && os.SameFile(ownedOutput, current) && current.IsDir() {
				os.RemoveAll(output)
			}
		}
	}()
	stage, e := os.MkdirTemp(output, ".build-")
	if e != nil {
		return fail("private build directory unavailable")
	}
	defer func() {
		if current, e := os.Lstat(output); e == nil && os.SameFile(ownedOutput, current) {
			os.RemoveAll(stage)
		}
	}()
	if e = os.Mkdir(filepath.Join(stage, "bin"), 0700); e != nil {
		return fail("private build directory unavailable")
	}
	entries := make([]release.Entry, 0, len(names)+len(names)+3+len(projectLicenseFiles)+len(packaged))
	infos := make([]binaryInfo, 0, len(names))
	for _, name := range names {
		path := filepath.Join(stage, "bin", name)
		if _, e = run(ctx, goBinary, binaryArgs(path, name), env, repo); e != nil {
			return fail("release binary build failed")
		}
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > release.MaxFileBytes {
			return fail("invalid release binary")
		}
		f, e := os.Open(path)
		if e != nil {
			return fail("release binary unavailable")
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil {
			return fail("release binary hash failed")
		}
		sum := hex.EncodeToString(h.Sum(nil))
		entries = append(entries, release.Entry{Path: "bin/" + name, Size: st.Size(), SHA256: sum, Mode: 0755})
		info, e := inspectBinary(ctx, run, goBinary, env, repo, path, name, st.Size(), sum)
		if e != nil {
			return Result{}, e
		}
		infos = append(infos, info)
	}
	licensed, licenseID, e := projectLicense(repo, stage)
	if e != nil {
		return Result{}, e
	}
	entries = append(entries, licensed...)
	supply, e := supplyChainFiles(ctx, run, goBinary, env, repo, stage, o.Version, head, licenseID, infos)
	if e != nil {
		return Result{}, e
	}
	entries = append(entries, supply...)
	shipped, e := packagedFiles(repo, stage)
	if e != nil {
		return Result{}, e
	}
	entries = append(entries, shipped...)
	compat, e := compatFile(repo, stage, o.Compat, o.Version, head)
	if e != nil {
		return Result{}, e
	}
	entries = append(entries, compat...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	after, e := cleanHead(ctx, run, repo)
	if e != nil || after != head {
		return fail("source changed during release build")
	}
	base := archiveBase(o.Version)
	archiveName := base + ".tar.gz"
	archivePath := filepath.Join(output, archiveName)
	if e = writeArchive(archivePath, stage, entries); e != nil {
		return fail("release archive failed")
	}
	f, e := os.Open(archivePath)
	if e != nil {
		return fail("release archive unavailable")
	}
	h := sha256.New()
	size, e := io.Copy(h, f)
	f.Close()
	if e != nil {
		return fail("release archive hash failed")
	}
	archiveSHA256 := hex.EncodeToString(h.Sum(nil))
	if reviewed {
		if archiveSHA256 != o.ExpectedArchiveSHA256 {
			return fail("release archive differs from review")
		}
		if ctx.Err() != nil {
			return fail("release build canceled")
		}
		key, keyID, e = loadKey(keyPath)
		if e != nil {
			return Result{}, e
		}
		defer clear(key)
		if keyID != o.ExpectedKeyID {
			return fail("release publisher differs from review")
		}
	}
	m := release.Manifest{Format: release.Format, Product: release.Product, Version: o.Version, SourceCommit: head, GoVersion: GoVersion, OS: "linux", Arch: "amd64", KeyID: keyID, Archive: release.Archive{Name: archiveName, Size: size, SHA256: archiveSHA256}, Files: entries}
	if ctx.Err() != nil {
		return fail("release build canceled")
	}
	raw, sig, e := release.Sign(m, key)
	if e != nil {
		return fail("release manifest signing failed")
	}
	result = Result{Archive: archivePath, Manifest: filepath.Join(output, base+".manifest.json"), Signature: filepath.Join(output, base+".manifest.sig"), Companion: filepath.Join(output, base+"."+companion)}
	if e = exclusive(result.Manifest, raw, 0600); e != nil {
		return fail("manifest output failed")
	}
	if e = exclusive(result.Signature, sig, 0600); e != nil {
		return fail("signature output failed")
	}
	src, e := os.Open(filepath.Join(stage, "bin", companion))
	if e != nil {
		return fail("companion unavailable")
	}
	defer src.Close()
	dst, e := os.OpenFile(result.Companion, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		return fail("companion output failed")
	}
	_, e = io.Copy(dst, src)
	if e == nil {
		e = dst.Sync()
	}
	ce := dst.Close()
	if e != nil || ce != nil {
		return fail("companion output failed")
	}
	if e = os.RemoveAll(stage); e != nil {
		return fail("build staging cleanup failed")
	}
	dir, e := os.Open(output)
	if e != nil {
		return fail("output sync failed")
	}
	e = dir.Sync()
	dir.Close()
	if e != nil {
		return fail("output sync failed")
	}
	finalHead, finalErr := cleanHead(ctx, run, repo)
	if ctx.Err() != nil || finalErr != nil || finalHead != head {
		return fail("source changed or build canceled before publication")
	}
	success = true
	return result, nil
}
func exclusive(path string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func writeArchive(path, stage string, entries []release.Entry) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	gz.Header = gzip.Header{OS: 255}
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		hdr := &tar.Header{Name: entry.Path, Mode: int64(entry.Mode), Size: entry.Size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		if e = tw.WriteHeader(hdr); e != nil {
			return e
		}
		src, e := os.Open(filepath.Join(stage, filepath.FromSlash(entry.Path)))
		if e != nil {
			return e
		}
		_, e = io.CopyN(tw, src, entry.Size)
		src.Close()
		if e != nil {
			return e
		}
	}
	if e = tw.Close(); e != nil {
		return e
	}
	if e = gz.Close(); e != nil {
		return e
	}
	return f.Sync()
}

func binaryArgs(path, name string) []string {
	return []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", path, "./cmd/" + name}
}

// The manifest names the target and the SPDX sourceInfo promises trimmed
// paths and cgo disabled. Check each executable before emitting either.
// Other toolchain settings may be present. Never log their values.
func validBinarySettings(settings []debug.BuildSetting) bool {
	got := make(map[string]string, len(settings))
	for _, s := range settings {
		if _, seen := got[s.Key]; seen || s.Key == "vcs" || strings.HasPrefix(s.Key, "vcs.") {
			return false
		}
		got[s.Key] = s.Value
	}
	return got["GOOS"] == "linux" && got["GOARCH"] == "amd64" &&
		got["CGO_ENABLED"] == "0" && got["-trimpath"] == "true"
}

// inspectBinary reads the embedded build info of a just-built binary and records whether it
// links the HTTP package that embeds the vendored browser libraries.
func inspectBinary(ctx context.Context, run runner, goBinary string, env []string, repo, path, name string, size int64, sum string) (binaryInfo, error) {
	bi, e := readBuildInfo(path)
	if e != nil || bi == nil || bi.GoVersion != GoVersion || bi.Main.Path == "" || bi.Path != bi.Main.Path+"/cmd/"+name {
		return binaryInfo{}, scFail("embedded build info of %s is unreadable or unexpected", name)
	}
	if !validBinarySettings(bi.Settings) {
		return binaryInfo{}, scFail("unexpected embedded build settings of %s", name)
	}
	info := binaryInfo{Name: name, Size: size, SHA256: sum, GoVersion: bi.GoVersion, MainPath: bi.Main.Path, Deps: append([]*debug.Module(nil), bi.Deps...)}
	sort.Slice(info.Deps, func(i, j int) bool { return info.Deps[i].Path < info.Deps[j].Path })
	out, e := run(ctx, goBinary, []string{"list", "-mod=readonly", "-deps", "-f", "{{.ImportPath}}", "./cmd/" + name}, env, repo)
	if e != nil {
		return binaryInfo{}, scFail("package list of %s unavailable", name)
	}
	for _, p := range strings.Fields(string(out)) {
		if p == bi.Main.Path+"/internal/httpapi" {
			info.Vendored = true
		}
	}
	return info, nil
}

// supplyChainFiles writes one SPDX SBOM per binary and the combined third-party notices into
// the staging tree and returns their manifest entries. These ordinary archive entries
// are covered by the signed manifest's per-file size and SHA-256.
func supplyChainFiles(ctx context.Context, run runner, goBinary string, env []string, repo, stage, version, commit, licenseID string, infos []binaryInfo) ([]release.Entry, error) {
	inv, e := collectInventory(ctx, run, goBinary, env, repo, infos)
	if e != nil {
		return nil, e
	}
	files := map[string][]byte{release.ThirdPartyNoticesPath: buildNotices(version, commit, licenseID, inv)}
	for _, info := range infos {
		doc, e := buildSBOM(version, commit, licenseID, info, inv)
		if e != nil {
			return nil, scFail("SBOM for %s could not be rendered", info.Name)
		}
		files["sbom/"+info.Name+".spdx.json"] = doc
	}
	if e = os.Mkdir(filepath.Join(stage, "sbom"), 0700); e != nil {
		return nil, scFail("staging directory unavailable")
	}
	var entries []release.Entry
	for path, data := range files {
		if int64(len(data)) > release.MaxFileBytes {
			return nil, scFail("%s exceeds the per-file limit", path)
		}
		if e = exclusive(filepath.Join(stage, filepath.FromSlash(path)), data, 0600); e != nil {
			return nil, scFail("%s could not be staged", path)
		}
		entries = append(entries, release.Entry{Path: path, Size: int64(len(data)), SHA256: digest(data), Mode: 0644})
	}
	return entries, nil
}

// projectLicenseFiles are the project's own licence and notice (owner decision G4,
// 2026-12-05), shipped verbatim at the archive root in every manifest format.
var projectLicenseFiles = []packagedFile{
	{"LICENSE", release.LicensePath},
	{"NOTICE", release.NoticePath},
}

// projectLicense stages LICENSE and NOTICE from the clean source tree under the same
// rules as the packaging files (bounded regular files, never links) and returns their
// entries and the SPDX identifier recognized in LICENSE. A source without both files,
// or whose LICENSE text is not a recognized licence, is refused: the SBOMs and notices
// would otherwise state a licence the archive does not carry.
func projectLicense(repo, stage string) ([]release.Entry, string, error) {
	entries := make([]release.Entry, 0, len(projectLicenseFiles))
	id := ""
	for _, p := range projectLicenseFiles {
		data, e := readPackaged(repo, filepath.Join(repo, filepath.FromSlash(p.Source)))
		if e != nil {
			return nil, "", scFail("project %s missing or invalid", p.Source)
		}
		if p.Path == release.LicensePath {
			if id = recognizeLicense(data); id == "" {
				return nil, "", scFail("project LICENSE is not a recognizable license")
			}
		}
		if e = exclusive(filepath.Join(stage, filepath.FromSlash(p.Path)), data, 0600); e != nil {
			return nil, "", scFail("project %s could not be staged", p.Source)
		}
		entries = append(entries, release.Entry{Path: p.Path, Size: int64(len(data)), SHA256: digest(data), Mode: 0644})
	}
	return entries, id, nil
}

// packagedFiles copies the reviewed packaging files from the clean source tree into the
// staging tree. Each source must be a bounded regular file (never a link) inside the
// repository; the clean-tree checks before and after the build bind it to HEAD.
func packagedFiles(repo, stage string) ([]release.Entry, error) {
	entries := make([]release.Entry, 0, len(packaged))
	for _, p := range packaged {
		source := filepath.Join(repo, filepath.FromSlash(p.Source))
		if !inside(repo, source) {
			return nil, errors.New("packaged file outside source")
		}
		data, e := readPackaged(repo, source)
		if e != nil {
			return nil, errors.New("packaged file missing or invalid: " + p.Source)
		}
		target := filepath.Join(stage, filepath.FromSlash(p.Path))
		if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
			return nil, errors.New("staging directory unavailable")
		}
		if e = exclusive(target, data, 0600); e != nil {
			return nil, errors.New("packaged file could not be staged")
		}
		entries = append(entries, release.Entry{Path: p.Path, Size: int64(len(data)), SHA256: digest(data), Mode: 0644})
	}
	return entries, nil
}

// readPackaged reads one bounded regular packaged file. repo is already resolved, so
// a parent directory that resolves elsewhere (a tracked directory symlink) is
// refused, and the file itself is opened without following a final link and
// checked on the open descriptor, so a swap after validation cannot substitute it.
func readPackaged(repo, source string) ([]byte, error) {
	parent, e := filepath.EvalSymlinks(filepath.Dir(source))
	if e != nil || parent != filepath.Dir(source) || !inside(repo, parent) {
		return nil, errors.New("packaged file parent is not a plain source directory")
	}
	f, e := os.OpenFile(source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxPackagedBytes {
		return nil, errors.New("packaged file is not a bounded regular file")
	}
	data, e := io.ReadAll(io.LimitReader(f, maxPackagedBytes+1))
	if e != nil || int64(len(data)) != st.Size() {
		return nil, errors.New("packaged file changed while reading")
	}
	return data, nil
}

// companion is the shipped binary that build also publishes beside the manifest as
// <base>.<companion>: the verifier that scripts/release/verify-bootstrap-v4.py
// authenticates (bin/shapebox in the signed manifest) without executing it.
const companion = "shapebox"

// product is the signed product name, also used in the SBOMs and notices.
const product = release.Product

// archiveBase is the name of a release's archive, manifest, signature and companion
// without their suffixes.
func archiveBase(version string) string { return product + "-" + version + "-linux-amd64" }
