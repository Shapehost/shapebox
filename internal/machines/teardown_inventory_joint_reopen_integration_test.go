//go:build integration && unix

package machines

import (
	"context"
	"crypto/ed25519"
	"os"
	"testing"
)

// Only the fresh service-file review uses this operator fixture. The
// original qualified review retains its long-lived custodian process.
type jointReopenedCustody struct {
	restart       qualifiedCustodyRestart
	proof         pairedCustodyProof
	digest        [32]byte
	writer        *os.File
	seen          map[[32]byte]bool
	scopes, signs int
}

func (in *restartInput) retainServiceAnchor(t *testing.T) {
	t.Helper()
	if in.Enrollment == nil || in.Sources[0] == nil || in.custodian != nil {
		t.Fatal("missing fresh service review")
	}
	a := in.saveAnchor(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(priv) })
	key := [32]byte(pub)
	proof, err := a.custodyProof(key)
	if err != nil {
		t.Fatal(err)
	}
	selector := qualifiedIssuerSelector{Key: key, Installation: proof.Installation, Challenge: proof.Challenge, Enrollment: *in.Enrollment, Anchor: proof.Anchor}
	raw, digest, err := selector.encode()
	if err != nil || !selector.matches(a) {
		t.Fatal("invalid service selector", err)
	}
	in.SelectorPath = publishRestartSelector(t, raw)
	clear(raw)
	in.Enrollment = nil
	pins, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close(); pins.Close() })
	op := &jointReopenedCustody{proof: proof, digest: digest, writer: writer, seen: make(map[[32]byte]bool)}
	source := in.Sources[0]
	op.restart = qualifiedCustodyRestart{
		SelectorPath: in.SelectorPath, AnchorPath: in.AnchorPath, Key: key, Installation: proof.Installation, Challenge: proof.Challenge,
		Current: func(context.Context) ([32]byte, error) { return op.digest, nil },
		Scope:   func(ctx context.Context) (teardownReviewScope, error) { op.scopes++; return source(ctx) },
		Sign:    func(_ context.Context, msg []byte) ([]byte, error) { op.signs++; return ed25519.Sign(priv, msg), nil },
	}
	in.custodian = &restartCustodian{qualified: true, pins: pins, reopened: op}
}

func (o *jointReopenedCustody) challenge(t *testing.T, ctx context.Context, nonce [32]byte) restartFrame {
	t.Helper()
	if nonce == [32]byte{} || o.seen[nonce] {
		t.Fatal("repeated service custody challenge")
	}
	o.seen[nonce] = true
	proof, sig, err := runReopenedCustody(t, ctx, o.restart, o.proof, nonce, false)
	if ctx.Err() != nil || (err != nil && (err != ErrConflict || proof != (pairedCustodyProof{}) || sig != nil)) {
		t.Fatal("unexpected service custody response", err)
	}
	return restartFrame{Kind: "scope", Proof: proof, Data: sig}
}

func (o *jointReopenedCustody) check(t *testing.T, processes, scopes, signs int) {
	t.Helper()
	if len(o.seen) != processes || o.scopes != scopes || o.signs != signs {
		t.Fatalf("service custody processes=%d observations=%d signatures=%d", len(o.seen), o.scopes, o.signs)
	}
}
