package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestDrillExtractionReplay is a diagnostic only. Supply a protected,
// reviewed disposable build directory with a public test key and build-a.
// Never run any payload. Use go test -count=N -failfast to repeat.
func TestDrillExtractionReplay(t *testing.T) {
	root := os.Getenv("SHAPEBOX_TEST_DRILL_ARTIFACTS")
	if root == "" {
		t.Skip("requires disposable drill archive")
	}
	const version = "v0.0.0-drill.1"
	base := filepath.Join(root, "build-a", "shapebox-"+version+"-linux-amd64")
	pub, err := ReadTrustedKey(filepath.Join(root, "release-signing-test.pub.pem"))
	if err != nil {
		t.Fatal("public key read refused")
	}
	mp, sp, ap := base+".manifest.json", base+".manifest.sig", base+".tar.gz"
	want := Expectation{Version: version, OS: "linux", Arch: "amd64"}
	m, compat, err := VerifyWithCompat(t.Context(), mp, sp, ap, pub, want)
	if err != nil {
		t.Fatalf("verify refused: invalid=%t", errors.Is(err, ErrInvalid))
	}
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	var creates, syncs int
	last := "before staging"
	setFault(t, func(op, _ string) error {
		last = op
		switch op {
		case "create":
			creates++
		case "sync":
			syncs++
		}
		return nil
	})
	actual, record, err := ExtractWithCompat(t.Context(), mp, sp, ap, pub, want, dest)
	if err != nil {
		var xe *ExtractError
		t.Fatalf("extract refused: invalid=%t filesystem=%t last_step=%s creates=%d syncs=%d entries=%d", errors.Is(err, ErrInvalid), errors.As(err, &xe), last, creates, syncs, len(m.Files))
	}
	if !reflect.DeepEqual(m, actual) || !reflect.DeepEqual(compat, record) || creates != len(m.Files) || syncs != len(m.Files) || last != "parentsync" {
		t.Fatal("receipt or extraction sequence mismatch")
	}
	for i, f := range m.Files {
		file, e := openRegular(filepath.Join(dest, f.Path), f.Size)
		if e != nil {
			t.Fatalf("cannot open entry %d", i)
		}
		h := sha256.New()
		n, e := io.Copy(h, file)
		if file.Close() != nil || e != nil || n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			t.Fatalf("entry %d digest mismatch", i)
		}
	}
}
