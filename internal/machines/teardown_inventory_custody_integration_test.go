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
	"strings"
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

// The witness retains the reference digest outside both custody files.
// Paths are supplied by the test harness, never by the Linux reviewer.
type jointCustody struct {
	Path, Reference string
	Pin             [32]byte
	Observation     teardownproof.PairedRevalidation
}

type jointSupervisorInput struct {
	Path, Reference string
	Input           jointCustodyInput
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
	c := jointCustody{Path: filepath.Join(t.TempDir(), "custody"), Reference: filepath.Join(t.TempDir(), "reference"), Observation: expected}
	raw, err := json.Marshal(jointSupervisorInput{c.Path, c.Reference, jointCustodyInput{expected, record, commitment}})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var result bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestJointCustodySupervisor$")
	cmd.Env = []string{"SHAPEBOX_TEST_CUSTODY_SUPERVISOR=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = &result
	if err := cmd.Run(); err != nil || result.Len() != len(c.Pin) {
		t.Fatal("custody supervisor failed", err)
	}
	copy(c.Pin[:], result.Bytes())
	return c
}

func syncCustodyDirectory(t *testing.T, path string) {
	t.Helper()
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err != nil || closeErr != nil {
		t.Fatal("custody directory sync", err, closeErr)
	}
}

// The first supervisor exits before the new reader is launched. Only
// the pinned digest crosses the process boundary back to the witness.
func TestJointCustodySupervisor(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CUSTODY_SUPERVISOR") != "1" {
		t.Skip("one-shot joint fixture child")
	}
	var request jointSupervisorInput
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&request); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(request.Input)
	if err != nil {
		t.Fatal(err)
	}
	c := jointCustody{Path: request.Path, Reference: request.Reference, Observation: request.Input.Observation}
	var ref teardownproof.PairedReference
	ctx := t.Context()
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
	if runErr != nil || err != nil || closeErr != nil || pub.Len() != len(ref.Key)+len(ref.Digest) {
		t.Fatal("custody writer failed", runErr, err, closeErr)
	}
	syncCustodyDirectory(t, c.Path)
	stat := info.Sys().(*syscall.Stat_t)
	ref.Device, ref.Inode = uint64(stat.Dev), uint64(stat.Ino)
	copy(ref.Key[:], pub.Bytes())
	copy(ref.Digest[:], pub.Bytes()[len(ref.Key):])
	raw, err := c.Observation.ReferenceMessage(ref)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := os.OpenFile(c.Reference, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rf.Write(raw); err != nil {
		rf.Close()
		t.Fatal(err)
	}
	err = rf.Sync()
	if closeErr := rf.Close(); err != nil || closeErr != nil {
		t.Fatal("reference sync", err, closeErr)
	}
	syncCustodyDirectory(t, c.Reference)
	c.Pin = sha256.Sum256(raw)
	got, pin, err := c.read(ctx)
	if err != nil || got != request.Input.Record || pin != request.Input.Commitment {
		t.Fatal("custody readback mismatch", err)
	}
	if _, err := os.Stderr.Write(c.Pin[:]); err != nil {
		t.Fatal(err)
	}
}

func (c jointCustody) reference() (teardownproof.PairedReference, error) {
	var zero teardownproof.PairedReference
	f, err := os.OpenFile(c.Reference, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, ErrConflict
	}
	defer f.Close()
	if _, err := jointCustodyFile(f, int64(teardownproof.PairedReferenceSize)); err != nil {
		return zero, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(teardownproof.PairedReferenceSize)+1))
	if err != nil {
		return zero, ErrConflict
	}
	return c.Observation.RecoverReference(raw, c.Pin)
}

func (c jointCustody) read(ctx context.Context) ([32]byte, [32]byte, error) {
	return c.readWithHook(ctx, nil)
}

// Keep the first descriptor open until the named file has been compared
// again, so a replacement cannot reuse the original inode during the read.
func (c jointCustody) readWithHook(ctx context.Context, afterVerify func()) ([32]byte, [32]byte, error) {
	var zero [32]byte
	if ctx.Err() != nil || c.Pin == zero {
		return zero, zero, ErrConflict
	}
	ref, err := c.reference()
	if err != nil {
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
	if uint64(stat.Dev) != ref.Device || uint64(stat.Ino) != ref.Inode {
		return zero, zero, ErrConflict
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(jointCustodySize)+1))
	if err != nil {
		return zero, zero, ErrConflict
	}
	record, commitment, err := c.Observation.VerifyCustody(data, ref.Key, ref.Digest)
	if err != nil {
		return zero, zero, ErrConflict
	}
	if afterVerify != nil {
		afterVerify()
	}
	after, checkErr := c.reference()
	if checkErr != nil || after != ref || !c.matchesEnvelope(info, data) || ctx.Err() != nil {
		return zero, zero, ErrConflict
	}
	return record, commitment, nil
}

func (c jointCustody) matchesEnvelope(original os.FileInfo, verified []byte) bool {
	f, err := os.OpenFile(c.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := jointCustodyFile(f, int64(jointCustodySize))
	if err != nil || !os.SameFile(original, info) {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(jointCustodySize)+1))
	if err != nil || !bytes.Equal(verified, data) {
		return false
	}
	if _, err := jointCustodyFile(f, int64(jointCustodySize)); err != nil {
		return false
	}
	named, err := os.Lstat(c.Path)
	return err == nil && os.SameFile(original, named)
}

func TestJointCustodyEnvelopeDuringRead(t *testing.T) {
	plan, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	obs := teardownproof.PairedRevalidation{
		Actor: "admin", SecondAdmin: "second", NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation,
		Challenge: plan, ExportSHA256: generation, ApprovalSHA256: plan, QualificationChallengeID: plan[:32],
		QualificationReceiptSHA256: generation, Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2},
		Successor: teardownproof.AssignmentAnchor{NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation, Seq: 2, Hash: [32]byte{1}},
	}
	record, commitment := [32]byte{3}, [32]byte{4}
	for _, name := range []string{"stable", "identical replacement", "in-place change", "mode change", "removed"} {
		t.Run(name, func(t *testing.T) {
			c := writeJointCustody(t, t.Context(), obs, record, commitment)
			data, err := os.ReadFile(c.Path)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			got, pin, err := c.readWithHook(t.Context(), func() {
				called = true
				var changeErr error
				switch name {
				case "identical replacement":
					replacement := c.Path + ".new"
					if err := os.WriteFile(replacement, data, 0600); err != nil {
						t.Fatal(err)
					}
					changeErr = os.Rename(replacement, c.Path)
				case "in-place change":
					data[len(data)-1] ^= 1
					changeErr = os.WriteFile(c.Path, data, 0600)
				case "mode change":
					changeErr = os.Chmod(c.Path, 0400)
				case "removed":
					changeErr = os.Remove(c.Path)
				}
				if changeErr != nil {
					t.Fatal(changeErr)
				}
			})
			if !called {
				t.Fatal("did not reach envelope verification")
			}
			if name == "stable" {
				if err != nil || got != record || pin != commitment {
					t.Fatal("stable envelope refused", err)
				}
			} else if err != ErrConflict || got != [32]byte{} || pin != [32]byte{} {
				t.Fatal("changed envelope did not fail closed", err)
			}
		})
	}
}

func (c jointCustody) commitment(ctx context.Context) ([32]byte, error) {
	_, pin, err := c.read(ctx)
	return pin, err
}

// A new process receives the witness pin, original observation and paths. In particular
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
