//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const (
	jointCustodyDomain = "shapebox/joint-test/paired-custody/v1\x00"
	jointCustodyBody   = len(jointCustodyDomain) + 3*sha256.Size
	jointCustodySize   = jointCustodyBody + ed25519.SignatureSize
)

// A disposable writer exits before the supervisor can use the record. The
// supervisor still holds the verification key and the approved observation
// across reviewer restarts. This is not a production key or recovery path.
type jointCustody struct {
	path  string
	file  os.FileInfo
	key   [ed25519.PublicKeySize]byte
	scope [32]byte
}

func jointCustodyFile(f *os.File, size int64) (os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil || info.Mode() != 0600 || info.Size() != size {
		return nil, ErrConflict
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return nil, ErrConflict
	}
	return info, nil
}

func TestJointCustodyWriter(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CUSTODY_WRITER") != "1" {
		t.Skip("one-shot joint fixture child")
	}
	f := os.NewFile(3, "custody")
	if f == nil {
		t.Fatal("missing custody descriptor")
	}
	if _, err := jointCustodyFile(f, 0); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(os.Stdin, int64(jointCustodyBody)+1))
	if err != nil || len(body) != jointCustodyBody || !bytes.HasPrefix(body, []byte(jointCustodyDomain)) {
		t.Fatal("invalid custody input")
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(append(body, ed25519.Sign(key, body)...)); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	// Go's test harness writes its own status on stdout.
	if _, err = os.Stderr.Write(pub); err != nil {
		t.Fatal(err)
	}
}

func writeJointCustody(t *testing.T, ctx context.Context, expected teardownproof.PairedRevalidation, record, commitment [32]byte) jointCustody {
	t.Helper()
	scope, err := json.Marshal(expected)
	if err != nil || record == [32]byte{} || commitment == [32]byte{} {
		t.Fatal("missing original custody pins", err)
	}
	dir := t.TempDir()
	c := jointCustody{path: filepath.Join(dir, "custody"), scope: sha256.Sum256(scope)}
	body := append([]byte(jointCustodyDomain), c.scope[:]...)
	body = append(body, record[:]...)
	body = append(body, commitment[:]...)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var pub bytes.Buffer
	child := exec.CommandContext(ctx, exe, "-test.run=^TestJointCustodyWriter$")
	child.Env = []string{"SHAPEBOX_TEST_CUSTODY_WRITER=1", "GORACE=atexit_sleep_ms=0"}
	child.ExtraFiles = []*os.File{f}
	child.Stdin = bytes.NewReader(body)
	child.Stderr = &pub
	runErr := child.Run()
	c.file, err = jointCustodyFile(f, int64(jointCustodySize))
	closeErr := f.Close()
	if runErr != nil || err != nil || closeErr != nil || pub.Len() != len(c.key) {
		t.Fatal("custody writer failed", runErr, err, closeErr)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err != nil || closeErr != nil {
		t.Fatal("custody directory sync", err, closeErr)
	}
	copy(c.key[:], pub.Bytes())
	got, pin, err := c.read(ctx)
	if err != nil || got != record || pin != commitment {
		t.Fatal("custody readback mismatch", err)
	}
	return c
}

func (c jointCustody) read(ctx context.Context) ([32]byte, [32]byte, error) {
	var zero [32]byte
	if ctx.Err() != nil || c.file == nil || c.key == zero {
		return zero, zero, ErrConflict
	}
	f, err := os.OpenFile(c.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, zero, ErrConflict
	}
	defer f.Close()
	info, err := jointCustodyFile(f, int64(jointCustodySize))
	if err != nil || !os.SameFile(info, c.file) {
		return zero, zero, ErrConflict
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(jointCustodySize)+1))
	if err != nil || len(data) != jointCustodySize || !bytes.HasPrefix(data, []byte(jointCustodyDomain)) ||
		!ed25519.Verify(c.key[:], data[:jointCustodyBody], data[jointCustodyBody:]) {
		return zero, zero, ErrConflict
	}
	pins := data[len(jointCustodyDomain):jointCustodyBody]
	record, commitment := [32]byte(pins[32:64]), [32]byte(pins[64:])
	if [32]byte(pins[:32]) != c.scope || record == zero || commitment == zero || ctx.Err() != nil {
		return zero, zero, ErrConflict
	}
	return record, commitment, nil
}

func (c jointCustody) commitment(ctx context.Context) ([32]byte, error) {
	_, pin, err := c.read(ctx)
	return pin, err
}
