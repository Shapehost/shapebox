package releasebuild

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/securityepoch"
)

// Slice A1 of docs/design/release-anti-rollback.md, build half: a version 2
// declaration carries security_epoch, and the build refuses an epoch that differs
// from securityepoch.Current in the source it builds.

const fixtureDeclarationV2 = `{"version":2,"release":"v1.2.3","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","security_epoch":4,"helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":[]}`

const fixtureCompatV2 = `{"version":2,"release":"v1.2.3","source_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","cp_min_schema_version":75,"node_rollback_floor":"v1.2.0","security_epoch":4,"helper_start_writes_state":false,"preflight_digest_version":2,"snapshot_format":"fc-1.16","transition_from":[]}` + "\n"

func epochSource(n string) string {
	return "package securityepoch\n\nconst Current = " + n + "\n"
}

func epochOptions(t *testing.T, declaration, source string) (Options, runner) {
	t.Helper()
	o, run := compatOptions(t, declaration)
	if source != "" {
		writeTree(t, o.Repository, map[string]string{securityepoch.SourcePath: source})
	}
	return o, run
}

func TestBuildEmitsCompatV2WithSourceEpoch(t *testing.T) {
	o, run := epochOptions(t, fixtureDeclarationV2+"\n", epochSource("4"))
	a, e := build(context.Background(), o, run)
	if e != nil {
		t.Fatal(e)
	}
	if got := extractVerified(t, o, a); string(got[release.CompatPath]) != fixtureCompatV2 {
		t.Fatalf("version 2 record bytes: %q", got[release.CompatPath])
	}
	key, _, _ := loadKey(o.SigningKeyFile)
	pub := key.Public().(ed25519.PublicKey)
	want := release.Expectation{Version: o.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: 4}
	if _, record, e := release.VerifyWithCompat(context.Background(), a.Manifest, a.Signature, a.Archive, pub, want); e != nil || record.Epoch() != 4 {
		t.Fatal("verified version 2 record", record, e)
	}
	want.MinSecurityEpoch = 5
	if _, _, e := release.VerifyWithCompat(context.Background(), a.Manifest, a.Signature, a.Archive, pub, want); !errors.Is(e, release.ErrBelowSecurityFloor) {
		t.Fatal("built release above its own epoch", e)
	}
}

func TestBuildRefusesEpochMismatch(t *testing.T) {
	v1 := fixtureDeclaration
	for name, c := range map[string]struct{ declaration, source string }{
		"v2 below source":         {fixtureDeclarationV2, epochSource("5")},
		"v2 above source":         {fixtureDeclarationV2, epochSource("3")},
		"v2 without source":       {fixtureDeclarationV2, ""},
		"v2 unparsable source":    {fixtureDeclarationV2, "package securityepoch\nconst Current = 2 + 2\n"},
		"v2 var source":           {fixtureDeclarationV2, "package securityepoch\nvar Current = 4\n"},
		"v1 with positive source": {v1, epochSource("1")},
		"v2 null epoch":           {strings.Replace(fixtureDeclarationV2, `"security_epoch":4`, `"security_epoch":null`, 1), epochSource("4")},
		"v2 missing epoch":        {strings.Replace(fixtureDeclarationV2, `"security_epoch":4,`, ``, 1), epochSource("4")},
		"v2 negative epoch":       {strings.Replace(fixtureDeclarationV2, `"security_epoch":4`, `"security_epoch":-4`, 1), epochSource("4")},
		"v2 float epoch":          {strings.Replace(fixtureDeclarationV2, `"security_epoch":4`, `"security_epoch":4.5`, 1), epochSource("4")},
		"v2 string epoch":         {strings.Replace(fixtureDeclarationV2, `"security_epoch":4`, `"security_epoch":"4"`, 1), epochSource("4")},
		"v2 over max":             {strings.Replace(fixtureDeclarationV2, `"security_epoch":4`, `"security_epoch":65536`, 1), epochSource("4")},
		"v2 case-variant key":     {strings.Replace(fixtureDeclarationV2, `"security_epoch"`, `"Security_Epoch"`, 1), epochSource("4")},
		"v2 duplicate key":        {strings.Replace(fixtureDeclarationV2, `"security_epoch":4,`, `"security_epoch":4,"security_epoch":4,`, 1), epochSource("4")},
		"v1 with epoch key":       {strings.Replace(v1, `"node_rollback_floor":"v1.2.0",`, `"node_rollback_floor":"v1.2.0","security_epoch":0,`, 1), epochSource("0")},
	} {
		t.Run(name, func(t *testing.T) {
			o, run := epochOptions(t, c.declaration, c.source)
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("mismatched or invalid epoch built")
			}
			if _, e := os.Lstat(o.OutputDir); e == nil {
				t.Fatal("failed build left output directory")
			}
		})
	}
	t.Run("source symlink", func(t *testing.T) {
		o, run := epochOptions(t, fixtureDeclarationV2, "")
		writeTree(t, o.Repository, map[string]string{"elsewhere.go": epochSource("4")})
		writeTree(t, o.Repository, map[string]string{"internal/securityepoch/.keep": "x"})
		if e := os.Symlink("../../elsewhere.go", o.Repository+"/"+securityepoch.SourcePath); e != nil {
			t.Fatal(e)
		}
		if _, e := build(context.Background(), o, run); e == nil {
			t.Fatal("linked epoch source built")
		}
	})
}

// TestBuildV1AcceptedAtSourceEpochZero keeps the existing version 1 declarations
// building in a tree that has the constant at 0, and a pre-mechanism tree without it.
func TestBuildV1AcceptedAtSourceEpochZero(t *testing.T) {
	for _, source := range []string{epochSource("0"), ""} {
		o, run := epochOptions(t, fixtureDeclaration, source)
		a, e := build(context.Background(), o, run)
		if e != nil {
			t.Fatal(e)
		}
		if got := extractVerified(t, o, a); string(got[release.CompatPath]) != fixtureCompat {
			t.Fatalf("version 1 record bytes: %q", got[release.CompatPath])
		}
	}
}

// TestRepositoryEpochSourceParses ties the real tree to the build check: the
// constant release-build reads is the one the binaries link.
func TestRepositoryEpochSourceParses(t *testing.T) {
	src, e := os.ReadFile("../../" + securityepoch.SourcePath)
	if e != nil {
		t.Fatal(e)
	}
	if v, e := securityepoch.ParseCurrent(src); e != nil || v != securityepoch.Current {
		t.Fatal(v, e)
	}
}
