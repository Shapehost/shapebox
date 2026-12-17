//go:build unix

package machines

import (
	"context"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the issuer may supply these paths, trusted reference digest and
// original observation. The node supplies none of them.
type pairedCustodyFiles struct {
	Path, Reference string
	Pin             [32]byte
	Observation     teardownproof.PairedRevalidation
}

type pairedCustodyRead struct {
	source              pairedCustodyFiles
	reference, envelope *pairedPrivateFile
	ref                 teardownproof.PairedReference
}

func (c pairedCustodyFiles) open(ctx context.Context) (*pairedCustodyRead, error) {
	if c.Pin == [32]byte{} {
		return nil, ErrConflict
	}
	const size = int64(teardownproof.PairedReferenceSize)
	file, err := openPairedPrivate(ctx, c.Reference, size, size)
	if err != nil {
		return nil, ErrConflict
	}
	pair := &pairedCustodyRead{source: c, reference: file}
	pair.ref, err = pair.readReference()
	if err != nil {
		file.close()
		return nil, ErrConflict
	}
	const envelopeSize = int64(teardownproof.PairedCustodySize)
	pair.envelope, err = openPairedPrivate(ctx, c.Path, envelopeSize, envelopeSize)
	if err != nil {
		file.close()
		return nil, ErrConflict
	}
	if _, _, err := pair.verify(ctx); err != nil {
		pair.close()
		return nil, ErrConflict
	}
	return pair, nil
}

func (p *pairedCustodyRead) close() {
	p.envelope.close()
	p.reference.close()
}

func (p *pairedCustodyRead) readReference() (teardownproof.PairedReference, error) {
	var raw [teardownproof.PairedReferenceSize]byte
	if n, err := p.reference.file.ReadAt(raw[:], 0); err != nil || n != len(raw) || !p.reference.intact() {
		return teardownproof.PairedReference{}, ErrConflict
	}
	return p.source.Observation.RecoverReference(raw[:], p.source.Pin)
}

// Keep both descriptors open across verification and the second read.
// A matching reference digest alone cannot detect an identical replacement.
func (p *pairedCustodyRead) verify(ctx context.Context) ([32]byte, [32]byte, error) {
	var zero [32]byte
	var raw [teardownproof.PairedCustodySize]byte
	if ctx == nil || ctx.Err() != nil || p.envelope.record.dev != p.ref.Device || p.envelope.record.ino != p.ref.Inode {
		return zero, zero, ErrConflict
	}
	if n, err := p.envelope.file.ReadAt(raw[:], 0); err != nil || n != len(raw) {
		return zero, zero, ErrConflict
	}
	record, pin, err := p.source.Observation.VerifyCustody(raw[:], p.ref.Key, p.ref.Digest)
	if err != nil {
		return zero, zero, ErrConflict
	}
	after, err := p.readReference()
	if err != nil || after != p.ref || !p.envelope.intact() || ctx.Err() != nil {
		return zero, zero, ErrConflict
	}
	return record, pin, nil
}

// commitmentFor checks the independently retained digest of the original
// locked node review. The private issuer record has a separate digest.
func (p *pairedCustodyRead) commitmentFor(ctx context.Context, lockedReview [32]byte) ([32]byte, error) {
	record, pin, err := p.verify(ctx)
	if err != nil || lockedReview == [32]byte{} || record != lockedReview {
		return [32]byte{}, ErrConflict
	}
	return pin, nil
}

func (c pairedCustodyFiles) read(ctx context.Context) ([32]byte, [32]byte, error) {
	pair, err := c.open(ctx)
	if err != nil {
		return [32]byte{}, [32]byte{}, ErrConflict
	}
	defer pair.close()
	return pair.verify(ctx)
}
