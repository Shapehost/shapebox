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
	jointCustodySize = teardownproof.PairedCustodySize
	jointCustodyBody = jointCustodySize - ed25519.SignatureSize
)

type jointCustodyInput struct {
	Observation        teardownproof.PairedRevalidation
	Record, Commitment [32]byte
}

// These public pins come from the supervisor, never from the reviewer's
// challenge or from the file being checked. No signing key is retained.
type jointCustody struct {
	Path          string
	Device, Inode uint64
	Key, Digest   [32]byte
	Observation   teardownproof.PairedRevalidation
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
	var input jointCustodyInput
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&input); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := input.Observation.CustodyMessage(input.Record, input.Commitment, [32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	envelope := append(body, ed25519.Sign(key, body)...)
	digest := sha256.Sum256(envelope)
	if _, err = f.Write(envelope); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	// Go's test harness writes its own status on stdout.
	if _, err = os.Stderr.Write(append(pub, digest[:]...)); err != nil {
		t.Fatal(err)
	}
}

func writeJointCustody(t *testing.T, ctx context.Context, expected teardownproof.PairedRevalidation, record, commitment [32]byte) jointCustody {
	t.Helper()
	body, err := json.Marshal(jointCustodyInput{expected, record, commitment})
	if err != nil {
		t.Fatal(err)
	}
	c := jointCustody{Path: filepath.Join(t.TempDir(), "custody"), Observation: expected}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(c.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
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
	info, err := jointCustodyFile(f, int64(jointCustodySize))
	closeErr := f.Close()
	if runErr != nil || err != nil || closeErr != nil || pub.Len() != len(c.Key)+len(c.Digest) {
		t.Fatal("custody writer failed", runErr, err, closeErr)
	}
	d, err := os.Open(filepath.Dir(c.Path))
	if err != nil {
		t.Fatal(err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err != nil || closeErr != nil {
		t.Fatal("custody directory sync", err, closeErr)
	}
	stat := info.Sys().(*syscall.Stat_t)
	c.Device, c.Inode = uint64(stat.Dev), uint64(stat.Ino)
	copy(c.Key[:], pub.Bytes())
	copy(c.Digest[:], pub.Bytes()[len(c.Key):])
	got, pin, err := c.read(ctx)
	if err != nil || got != record || pin != commitment {
		t.Fatal("custody readback mismatch", err)
	}
	return c
}

func (c jointCustody) read(ctx context.Context) ([32]byte, [32]byte, error) {
	var zero [32]byte
	if ctx.Err() != nil || c.Inode == 0 || c.Key == zero || c.Digest == zero {
		return zero, zero, ErrConflict
	}
	f, err := os.OpenFile(c.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, zero, ErrConflict
	}
	defer f.Close()
	info, err := jointCustodyFile(f, int64(jointCustodySize))
	if err != nil {
		return zero, zero, ErrConflict
	}
	stat := info.Sys().(*syscall.Stat_t)
	if uint64(stat.Dev) != c.Device || uint64(stat.Ino) != c.Inode {
		return zero, zero, ErrConflict
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(jointCustodySize)+1))
	if err != nil {
		return zero, zero, ErrConflict
	}
	record, commitment, err := c.Observation.VerifyCustody(data, c.Key, c.Digest)
	if err != nil || ctx.Err() != nil {
		return zero, zero, ErrConflict
	}
	return record, commitment, nil
}

func (c jointCustody) commitment(ctx context.Context) ([32]byte, error) {
	_, pin, err := c.read(ctx)
	return pin, err
}

// A new process receives only supervisor-held reference data. In particular
// it does not inherit the writer's file descriptor or either recovered pin.
func TestJointCustodyReader(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CUSTODY_READER") != "1" {
		t.Skip("one-shot joint fixture child")
	}
	var c jointCustody
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&c); err != nil {
		t.Fatal(err)
	}
	record, commitment, err := c.read(t.Context())
	if err != nil {
		if record != [32]byte{} || commitment != [32]byte{} {
			t.Fatal("refusal returned custody data")
		}
		// An explicit refusal is distinguishable from a failed launch.
		if _, err := os.Stderr.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := os.Stderr.Write(append(record[:], commitment[:]...)); err != nil {
		t.Fatal(err)
	}
}

func (c jointCustody) reload(t *testing.T, ctx context.Context, want bool) [32]byte {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestJointCustodyReader$")
	cmd.Env = []string{"SHAPEBOX_TEST_CUSTODY_READER=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = &result
	if err := cmd.Run(); err != nil {
		t.Fatal("custody reader failed", err)
	}
	if !want {
		if !bytes.Equal(result.Bytes(), []byte{0}) {
			t.Fatal("fresh reader did not refuse custody")
		}
		return [32]byte{}
	}
	record, commitment, err := c.read(ctx)
	if err != nil || !bytes.Equal(result.Bytes(), append(record[:], commitment[:]...)) {
		t.Fatal("fresh reader disagreed with supervisor", err)
	}
	return [32]byte(result.Bytes()[:32])
}
