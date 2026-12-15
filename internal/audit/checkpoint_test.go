package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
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

func TestVerifierAfterCheckpoint(t *testing.T) {
	rows := chain(4)
	key, next := fixtureKey(2), fixtureKey(3)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	id := checkpointBytes(1)
	first := SignedCheckpoint{Seq: 1, RowHash: [32]byte(rows[0].RowHash), CreatedMicros: 1, MACKeyID: checkpointBytes(4), NextPublicKey: [32]byte(next.Public().(ed25519.PublicKey))}
	first.NextKeyID = sha256.Sum256(first.NextPublicKey[:])
	signFixture(&first, key)
	last := SignedCheckpoint{Seq: 2, RowHash: [32]byte(rows[1].RowHash), CreatedMicros: 2, MACKeyID: first.MACKeyID}
	signFixture(&last, next)
	start := func() *Verifier {
		t.Helper()
		cs := []SignedCheckpoint{first, last}
		v, err := NewVerifierAfterCheckpoint(t.Context(), id, pin, cs)
		if err != nil {
			t.Fatal(err)
		}
		cs[1].RowHash[0] ^= 1
		return v
	}
	v := start()
	for _, row := range rows[2:] {
		v.Add(row)
	}
	if r := v.Finish(4, rows[3].RowHash); r.Result != ResultPassUnanchoredTail || r.Events != 2 || r.FirstSeq != 3 || r.LastSeq != 4 || r.Anchor != "none" {
		t.Fatal(r)
	}
	if r := start().Finish(2, rows[1].RowHash); r.Failure != nil || r.Events != 0 {
		t.Fatal(r)
	}
	if r := start().Finish(2, rows[0].RowHash); r.Failure == nil || r.Failure.Kind != KindHeadMismatch {
		t.Fatal(r)
	}
	v = start()
	v.Add(rows[3])
	if r := v.Finish(4, rows[3].RowHash); r.Failure == nil || r.Failure.Kind != KindSeqGap {
		t.Fatal(r)
	}

	// A self-consistent suffix can still point to the wrong predecessor.
	sub := rows[2]
	sub.PrevHash = rows[0].RowHash
	sub.RowHash = Hash(sub, sub.PrevHash)
	if r := verifyRows([]Row{sub}, 3, 3, sub.RowHash); r.Failure != nil {
		t.Fatal(r)
	}
	v = start()
	v.Add(sub)
	if r := v.Finish(3, sub.RowHash); r.Failure == nil || r.Failure.Kind != KindChainBreak {
		t.Fatal(r)
	}

	bad := last
	bad.RowHash[0] ^= 1
	for _, cs := range [][]SignedCheckpoint{nil, {last}, {first, bad}} {
		if v, err := NewVerifierAfterCheckpoint(t.Context(), id, pin, cs); v != nil || !errors.Is(err, ErrCheckpointSignature) {
			t.Fatal(v, err)
		}
	}
	last.Seq = math.MaxInt64
	signFixture(&last, next)
	if v, err := NewVerifierAfterCheckpoint(t.Context(), id, pin, []SignedCheckpoint{first, last}); v != nil || err == nil {
		t.Fatal(v, err)
	}
}

func TestVerifierAfterCheckpointSequenceLimit(t *testing.T) {
	key := fixtureKey(2)
	last := SignedCheckpoint{Seq: math.MaxInt64 - 1, RowHash: checkpointBytes(8), CreatedMicros: 1, MACKeyID: checkpointBytes(4)}
	signFixture(&last, key)
	v, err := NewVerifierAfterCheckpoint(t.Context(), checkpointBytes(1), [32]byte(key.Public().(ed25519.PublicKey)), []SignedCheckpoint{last})
	if err != nil {
		t.Fatal(err)
	}
	r := goldenRow()
	r.Seq = math.MaxInt64
	r.PrevHash = last.RowHash[:]
	r.RowHash = Hash(r, r.PrevHash)
	v.Add(r)
	if got := v.Finish(r.Seq, r.RowHash); got.Failure != nil || got.Events != 1 {
		t.Fatal(got)
	}
	r.Seq = math.MinInt64
	r.PrevHash = r.RowHash
	r.RowHash = Hash(r, r.PrevHash)
	v.Add(r)
	if got := v.Finish(r.Seq, r.RowHash); got.Failure == nil || got.Failure.Kind != KindSeqGap {
		t.Fatal(got)
	}
}

func TestZeroValueVerifierRequiresGenesis(t *testing.T) {
	row := chain(1)[0]
	row.PrevHash[0] = 1
	row.RowHash = Hash(row, row.PrevHash)
	var zero Verifier
	for _, v := range []*Verifier{&zero, NewVerifier(1)} {
		v.Add(row)
		if r := v.Finish(1, row.RowHash); r.Failure == nil || r.Failure.Kind != KindChainBreak {
			t.Fatal(r)
		}
	}
}
