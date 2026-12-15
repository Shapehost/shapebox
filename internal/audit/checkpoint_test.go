package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
)

func checkpointBytes(n byte) [32]byte { return [32]byte(bytes.Repeat([]byte{n}, 32)) }

func TestCheckpointFraming(t *testing.T) {
	// Cross-check against a separate Python struct.pack(">I", len(field))
	// encoder with big-endian uint64 sequence and timestamp.
	c := SignedCheckpoint{Seq: 257, CreatedMicros: 1797296000123456, RowHash: checkpointBytes(2), KeyID: checkpointBytes(3), MACKeyID: checkpointBytes(4)}
	if got := fmt.Sprintf("%x", sha256.Sum256(c.signingBytes(checkpointBytes(1)))); got != "36642e3ddd0673799230304f5a5afdedd7761df64d7d5b3585de1d818326870b" {
		t.Fatal(got)
	}
}

func fixtureKey(n byte) ed25519.PrivateKey {
	seed := checkpointBytes(n)
	return ed25519.NewKeyFromSeed(seed[:])
}
func signFixture(c *SignedCheckpoint, k ed25519.PrivateKey) {
	c.KeyID = sha256.Sum256(k.Public().(ed25519.PublicKey))
	c.Signature = [64]byte(ed25519.Sign(k, c.signingBytes(checkpointBytes(1))))
}

func TestCheckpointRotation(t *testing.T) {
	old, next := fixtureKey(2), fixtureKey(3)
	pin := [32]byte(old.Public().(ed25519.PublicKey))
	installation := checkpointBytes(1)
	a := SignedCheckpoint{Seq: 1, RowHash: checkpointBytes(5), CreatedMicros: 1, MACKeyID: checkpointBytes(6), NextMACKeyID: checkpointBytes(7), NextPublicKey: [32]byte(next.Public().(ed25519.PublicKey))}
	a.NextKeyID = sha256.Sum256(a.NextPublicKey[:])
	signFixture(&a, old)
	b := SignedCheckpoint{Seq: 2, RowHash: checkpointBytes(8), CreatedMicros: 2, MACKeyID: a.NextMACKeyID}
	signFixture(&b, next)
	check := func(id, pub [32]byte, want error, cs ...SignedCheckpoint) {
		t.Helper()
		if got := verifySignatures(t.Context(), id, pub, cs); !errors.Is(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	check(installation, pin, nil, a, b)
	bad := ErrCheckpointSignature
	check(installation, pin, bad)
	check(installation, pin, bad, b)
	check(installation, pin, bad, a, a)
	check(checkpointBytes(9), pin, bad, a, b)
	check(installation, a.NextPublicKey, bad, a, b)
	for _, edit := range []func(*SignedCheckpoint){
		func(c *SignedCheckpoint) { c.Seq++ },
		func(c *SignedCheckpoint) { c.RowHash[0]++ },
		func(c *SignedCheckpoint) { c.CreatedMicros++ },
		func(c *SignedCheckpoint) { c.KeyID[0]++ },
		func(c *SignedCheckpoint) { c.MACKeyID[0]++ },
		func(c *SignedCheckpoint) { c.NextKeyID[0]++ },
		func(c *SignedCheckpoint) { c.NextPublicKey[0]++ },
		func(c *SignedCheckpoint) { c.NextMACKeyID[0]++ },
		func(c *SignedCheckpoint) { c.Signature[0]++ },
	} {
		x := a
		edit(&x)
		check(installation, pin, bad, x)
	}
	// Even correctly signed rotations must follow the declared lineage.
	x := a
	x.NextKeyID[0]++
	signFixture(&x, old)
	check(installation, pin, bad, x)
	x = b
	signFixture(&x, old)
	check(installation, pin, bad, a, x)
	x = b
	x.MACKeyID = a.MACKeyID
	signFixture(&x, next)
	check(installation, pin, bad, a, x)
	x = b
	x.NextPublicKey = pin
	x.NextKeyID = a.KeyID
	signFixture(&x, next)
	check(installation, pin, bad, a, x)
	x = b
	x.NextMACKeyID = a.MACKeyID
	signFixture(&x, next)
	check(installation, pin, bad, a, x)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := verifySignatures(ctx, installation, pin, []SignedCheckpoint{a, b}); err != context.Canceled {
		t.Fatal(err)
	}
}
