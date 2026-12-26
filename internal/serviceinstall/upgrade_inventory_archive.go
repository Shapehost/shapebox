//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

// The custodian supplies a protected directory separate from the pin
// directory and installation. Never select a current head by listing it.
// Only the envelope is signed. The independent digest covers proof order
// and bytes. The responder still has to replay every proof before use.
type inventoryArchive struct {
	dir      *os.File
	node     string
	witness  ed25519.PublicKey
	syncFile func(*os.File) error
}

// A version tag followed by the envelope and zero or more proofs. Each
// string has a four-byte big-endian length. Never normalize JSON or UTF-8.
const inventoryTag = "shapebox-inventory-v1\x00"
const inventoryLimit = len(inventoryTag) + maxJSON + (16 << 20) + 4*1025

func (a inventoryArchive) authentic(r upgradeCurrentReply) bool {
	if r.Signature != nil || !r.bounded() {
		return false
	}
	inv := upgradeInventory{NodeID: a.node, Witness: a.witness, LatestSHA256: hash([]byte(r.Envelope))}
	_, err := inv.authenticate([]byte(r.Envelope))
	return err == nil
}

func writeInventory(f *os.File, r upgradeCurrentReply) error {
	if _, err := f.WriteString(inventoryTag); err != nil {
		return ErrRecoveryRequired
	}
	put := func(raw string) bool {
		if binary.Write(f, binary.BigEndian, uint32(len(raw))) != nil {
			return false
		}
		n, err := f.WriteString(raw)
		return err == nil && n == len(raw)
	}
	if !put(r.Envelope) {
		return ErrRecoveryRequired
	}
	for _, proof := range r.Proofs {
		if !put(proof) {
			return ErrRecoveryRequired
		}
	}
	return nil
}

func readInventory(f *os.File, size int64) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	in := &io.LimitedReader{R: f, N: size}
	var tag [len(inventoryTag)]byte
	if _, err := io.ReadFull(in, tag[:]); err != nil || string(tag[:]) != inventoryTag {
		return zero, ErrRecoveryRequired
	}
	get := func(limit uint32) string {
		var n uint32
		if binary.Read(in, binary.BigEndian, &n) != nil || n == 0 || n > limit || int64(n) > in.N {
			return ""
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(in, b); err != nil {
			return ""
		}
		return string(b)
	}
	r := upgradeCurrentReply{Envelope: get(maxJSON), Proofs: []string{}}
	if r.Envelope == "" {
		return zero, ErrRecoveryRequired
	}
	remaining := 16 << 20
	for in.N > 0 {
		if len(r.Proofs) >= 1024 {
			return zero, ErrRecoveryRequired
		}
		proof := get(128 << 10)
		if proof == "" || len(proof) > remaining {
			return zero, ErrRecoveryRequired
		}
		remaining -= len(proof)
		r.Proofs = append(r.Proofs, proof)
	}
	return r, nil
}

// Never replace an existing observation. After an uncertain publication
// load the independently known digest to revalidate and sync a complete file.
func (a inventoryArchive) store(ctx context.Context, r upgradeCurrentReply) (string, error) {
	if upgradeReviewExpired(ctx) || a.dir == nil || a.syncFile == nil || !a.authentic(r) {
		return "", ErrRecoveryRequired
	}
	a.witness = slices.Clone(a.witness)
	r.Proofs = slices.Clone(r.Proofs)
	digest := r.digest()
	stamp, err := publishPrivateObservation(ctx, a.dir, digest+".snapshot", int64(inventoryLimit), a.syncFile, func(f *os.File) error { return writeInventory(f, r) })
	if err != nil {
		return "", ErrRecoveryRequired
	}
	_, got, err := a.read(ctx, digest, false)
	if err != nil || got != stamp {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}

func (a inventoryArchive) load(ctx context.Context, digest string) (upgradeCurrentReply, error) {
	r, _, err := a.read(ctx, digest, true)
	return r, err
}

func (a inventoryArchive) read(ctx context.Context, digest string, resync bool) (upgradeCurrentReply, retirementStamp, error) {
	var zero upgradeCurrentReply
	if upgradeReviewExpired(ctx) || a.dir == nil || a.syncFile == nil || len(digest) != 64 || !validHash(digest) || len(a.witness) != ed25519.PublicKeySize {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	a.witness = slices.Clone(a.witness)
	parent, err := retirementOpened(a.dir, true)
	if err != nil {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	var result upgradeCurrentReply
	stamp, err := readPrivateEntry(a.dir, parent.dev, digest+".snapshot", false, int64(inventoryLimit), func(f *os.File, size int64) error {
		r, err := readInventory(f, size)
		if err != nil || !a.authentic(r) || r.digest() != digest || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if resync && (a.syncFile(f) != nil || a.syncFile(a.dir) != nil) {
			return ErrRecoveryRequired
		}
		result = r
		return nil
	})
	after, statErr := retirementOpened(a.dir, true)
	if err != nil || statErr != nil || after != parent || upgradeReviewExpired(ctx) {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	return result, stamp, nil
}

// Callers derive one basename from a verified digest and re-open the file
// to validate its identity and contents. An uncertain write reserves the name.
func publishPrivateObservation(ctx context.Context, dir *os.File, name string, limit int64, syncFile func(*os.File) error, write func(*os.File) error) (retirementStamp, error) {
	var zero retirementStamp
	if dir == nil || syncFile == nil || write == nil || filepath.Base(name) != name || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	parent, err := retirementOpened(dir, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	runtime.KeepAlive(dir)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), name)
	err = write(f)
	stamp, statErr := privateEntryOpened(f, false, limit)
	ok := err == nil && statErr == nil && stamp.dev == parent.dev && syncFile(f) == nil && syncFile(dir) == nil
	if f.Close() != nil || !ok || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return stamp, nil
}
