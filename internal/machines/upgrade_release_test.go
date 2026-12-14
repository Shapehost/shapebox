package machines

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

type upgradeReleaseFixture struct {
	manifest, signature, archive string
	pins                         upgradeReleasePins
}

func (f upgradeReleaseFixture) verify(ctx context.Context) (upgradeReleaseTarget, error) {
	return verifyUpgradeRelease(ctx, f.manifest, f.signature, f.archive, f.pins)
}

// Sign a complete disposable format-4 archive. Even the negative controls
// for upgrade eligibility must pass ordinary release verification.
func signedUpgradeRelease(t *testing.T, binary, contents string, mode uint32, preflight int) upgradeReleaseFixture {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	publisher, key, err := ed25519.GenerateKey(nil)
	check(err)
	execution, _, err := ed25519.GenerateKey(nil)
	check(err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	digest := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	m := release.Manifest{
		Format: release.Format, Product: release.Product, Version: "v2.1.0", SourceCommit: strings.Repeat("a", 40),
		GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: release.KeyID(publisher),
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(path string, data []byte, mode uint32) {
		t.Helper()
		entry := release.Entry{Path: path, Size: int64(len(data)), SHA256: digest(data), Mode: mode}
		m.Files = append(m.Files, entry)
		check(tw.WriteHeader(&tar.Header{Name: path, Size: entry.Size, Mode: int64(mode), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}))
		_, err := tw.Write(data)
		check(err)
	}
	for _, name := range []string{release.LicensePath, release.NoticePath, release.ThirdPartyNoticesPath} {
		add(name, []byte("fixture"), 0644)
	}
	add("bin/"+binary, []byte(contents), mode)
	sbom := fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"bin/%s","SPDXID":"SPDXRef-agent","versionInfo":%q,"checksums":[{"algorithm":"SHA256","checksumValue":%q}]}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-agent"}]}`, binary, m.Version, digest([]byte(contents)))
	add("sbom/"+binary+".spdx.json", []byte(sbom), 0644)
	epoch := 2
	if preflight != 0 {
		raw, err := release.CanonicalCompat(release.Compat{
			Version: 2, Release: m.Version, SourceCommit: m.SourceCommit, CPMinSchemaVersion: 99,
			NodeRollbackFloor: "v2.0.0", SecurityEpoch: &epoch, PreflightDigestVersion: preflight,
			SnapshotFormat: "v1", TransitionFrom: []string{},
		})
		check(err)
		add(release.CompatPath, raw, 0644)
	}
	check(tw.Close())
	check(gz.Close())
	m.Archive = release.Archive{Name: "release.tar.gz", Size: int64(buf.Len()), SHA256: digest(buf.Bytes())}
	raw, sig, err := release.Sign(m, key)
	check(err)
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		check(os.WriteFile(path, b, 0600))
		return path
	}
	f := upgradeReleaseFixture{
		manifest: write("manifest.json", raw), signature: write("manifest.sig", sig), archive: write(m.Archive.Name, buf.Bytes()),
		pins: upgradeReleasePins{
			Version: m.Version, ManifestSHA256: digest(raw), Publisher: publisher, OtherKeys: []ed25519.PublicKey{execution},
			SecurityFloor: &epoch, CPRelease: m.Version, PreviousRelease: "v2.0.0", CPSchemaVersion: 99,
		},
	}
	_, err = release.Verify(t.Context(), f.manifest, f.signature, f.archive, publisher, release.Expectation{Version: m.Version, OS: "linux", Arch: "amd64"})
	check(err)
	return f
}

func TestUpgradeReleasePins(t *testing.T) {
	f := signedUpgradeRelease(t, "node-agent", "helper", 0755, 2)
	want := upgradeReleaseTarget{Version: "v2.1.0", ManifestSHA256: f.pins.ManifestSHA256, HelperSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("helper"))), HelperSize: 6}
	for _, cp := range []string{"v2.1.0", "v2.3.0"} {
		c := f
		if cp != c.pins.Version {
			c.pins.CPRelease, c.pins.PreviousRelease = cp, c.pins.Version
		}
		if got, err := c.verify(t.Context()); err != nil || got != want {
			t.Fatalf("CP %s: %+v %v", cp, got, err)
		}
	}
	first := f
	first.pins.PreviousRelease = ""
	if got, err := first.verify(t.Context()); err != nil || got != want {
		t.Fatalf("first CP release %+v %v", got, err)
	}
	raw, err := os.ReadFile(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*upgradeReleasePins){
		"digest omits newline": func(p *upgradeReleasePins) {
			p.ManifestSHA256 = fmt.Sprintf("%x", sha256.Sum256(bytes.TrimSuffix(raw, []byte("\n"))))
		},
		"untrusted publisher":     func(p *upgradeReleasePins) { p.Publisher = make(ed25519.PublicKey, 32) },
		"reused publisher":        func(p *upgradeReleasePins) { p.OtherKeys = append(p.OtherKeys, p.Publisher) },
		"missing other keys":      func(p *upgradeReleasePins) { p.OtherKeys = nil },
		"unparseable predecessor": func(p *upgradeReleasePins) { p.PreviousRelease = "before" },
		"malformed other key":     func(p *upgradeReleasePins) { p.OtherKeys = []ed25519.PublicKey{nil} },
		"unknown floor":           func(p *upgradeReleasePins) { p.SecurityFloor = nil },
		"security rollback":       func(p *upgradeReleasePins) { p.SecurityFloor = new(int); *p.SecurityFloor = 3 },
		"old schema":              func(p *upgradeReleasePins) { p.CPSchemaVersion = 98 },
		"same precedence":         func(p *upgradeReleasePins) { p.PreviousRelease = p.CPRelease + "+other" },
		"unlisted release":        func(p *upgradeReleasePins) { p.CPRelease = "v2.4.0" },
		"wrong archive version":   func(p *upgradeReleasePins) { p.Version = p.PreviousRelease },
	} {
		t.Run(name, func(t *testing.T) {
			c := f
			change(&c.pins)
			if got, err := c.verify(t.Context()); err == nil || got != (upgradeReleaseTarget{}) {
				t.Fatalf("target %+v error %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.verify(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.archive, []byte("replaced"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := f.verify(t.Context()); err == nil || got != (upgradeReleaseTarget{}) {
		t.Fatalf("changed archive %+v %v", got, err)
	}
}

func TestUpgradeReleaseStandaloneOnly(t *testing.T) {
	for _, tc := range []struct {
		name, binary, contents string
		mode                   uint32
		preflight              int
	}{
		{"other executable", "shapebox", "cli", 0755, 2},
		{"empty binary", "node-agent", "", 0755, 2},
		{"non-executable", "node-agent", "helper", 0644, 2},
		{"missing compatibility", "node-agent", "helper", 0755, 0},
		{"legacy preflight", "node-agent", "helper", 0755, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := signedUpgradeRelease(t, tc.binary, tc.contents, tc.mode, tc.preflight)
			*f.pins.SecurityFloor = 0
			if got, err := f.verify(t.Context()); !errors.Is(err, ErrConflict) || got != (upgradeReleaseTarget{}) {
				t.Fatalf("target %+v error %v", got, err)
			}
		})
	}
}

// Simulate a deadline which passed while the context's cancellation callback
// is still queued. No timer or scheduler-dependent sleep is needed.
type delayedReleaseContext struct{ context.Context }

func (delayedReleaseContext) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestUpgradeReleaseExpiredReview(t *testing.T) {
	f := signedUpgradeRelease(t, "node-agent", "helper", 0755, 2)
	if got, err := f.verify(delayedReleaseContext{t.Context()}); !errors.Is(err, context.DeadlineExceeded) || got != (upgradeReleaseTarget{}) {
		t.Fatalf("release returned after deadline: %+v %v", got, err)
	}
}
