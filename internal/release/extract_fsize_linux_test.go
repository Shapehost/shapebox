//go:build linux

package release

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// REL-10 without the seam: a real kernel write refusal. RLIMIT_FSIZE makes the
// second 32 KiB write of bin/node-agent fail with EFBIG (SIGXFSZ ignored), as a
// full filesystem fails it with ENOSPC. The error is a typed write ExtractError,
// nothing is published, and the same call succeeds once the limit is gone.
func TestExtractRealWriteRefusalPublishesNothing(t *testing.T) {
	f, files := faultRelease(t)
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtractFsizeHelper$")
	cmd.Env = append(os.Environ(), "REL10_FSIZE="+strings.Join([]string{f.mp, f.sp, f.ap, hex.EncodeToString(f.pub), dest}, "|"))
	if out, e := cmd.CombinedOutput(); e != nil || !strings.Contains(string(out), "typed-write-efbig") {
		t.Fatalf("helper: %v %s", e, out)
	}
	assertNothingPublished(t, parent)
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
		t.Fatal("retry without the limit", e)
	}
	assertTree(t, dest, files)
}

func TestExtractFsizeHelper(t *testing.T) {
	env := os.Getenv("REL10_FSIZE")
	if env == "" {
		t.Skip("subprocess helper for TestExtractRealWriteRefusalPublishesNothing")
	}
	p := strings.Split(env, "|")
	pub, _ := hex.DecodeString(p[3])
	signal.Ignore(syscall.SIGXFSZ)
	if e := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 40 << 10, Max: unix.RLIM_INFINITY}); e != nil {
		t.Fatal(e)
	}
	_, e := Extract(context.Background(), p[0], p[1], p[2], ed25519.PublicKey(pub), faultWant, p[4])
	var xe *ExtractError
	if !errors.As(e, &xe) || xe.Op != "write" || xe.Published || !errors.Is(e, unix.EFBIG) {
		t.Fatal("real write refusal", e)
	}
	os.Stdout.WriteString("typed-write-efbig\n")
}
