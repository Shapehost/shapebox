package ratelimit

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

var t0 = time.Unix(1_800_000_000, 0)

func TestBucketRefillsAndReportsWait(t *testing.T) {
	r := Rate{Burst: 3, PerSecond: 2}
	b := NewBucket(r, t0)
	for i := 0; i < 3; i++ {
		if ok, _ := b.Take(r, t0); !ok {
			t.Fatal("burst refused", i)
		}
	}
	ok, wait := b.Take(r, t0)
	if ok || wait != 500*time.Millisecond {
		t.Fatal("empty bucket", ok, wait)
	}
	if ok, _ := b.Take(r, t0.Add(499*time.Millisecond)); ok {
		t.Fatal("refilled early")
	}
	if ok, _ := b.Take(r, t0.Add(500*time.Millisecond)); !ok {
		t.Fatal("did not refill")
	}
	if b.Full(r, t0.Add(time.Second)) || !b.Full(r, t0.Add(2*time.Second)) {
		t.Fatal("full state")
	}
	// A clock step backwards never mints tokens.
	if ok, _ := b.Take(r, t0); ok && b.Tokens(r, t0) > r.Burst {
		t.Fatal("backwards clock")
	}
	var zero Bucket
	if ok, _ := zero.Take(r, t0); !ok || zero.Tokens(r, t0) != 2 {
		t.Fatal("zero bucket starts full")
	}
}

func TestRateValidation(t *testing.T) {
	for _, bad := range []Rate{{0, 1}, {1, 0}, {1.5, 1}, {MaxBurst + 1, 1}, {1, MaxPerSecond + 1}, {1, -1}} {
		if bad.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	if (Rate{1, 0.001}).Validate() != nil || (Rate{MaxBurst, MaxPerSecond}).Validate() != nil {
		t.Fatal("rejected valid rate")
	}
}

func TestKeyedStaysBoundedUnderKeyFlood(t *testing.T) {
	k := NewKeyed(Rate{Burst: 5, PerSecond: 1}, 64)
	now := t0
	for i := 0; i < 100_000; i++ {
		k.Take(fmt.Sprint("flood-", i), now)
		now = now.Add(time.Microsecond)
		if k.Len() > 64 {
			t.Fatal("unbounded", k.Len())
		}
	}
	if k.Overflowed == 0 {
		t.Fatal("flood never reached the overflow bucket")
	}
}

// An attacker that drained its key cannot regain tokens by flooding fresh keys
// to force eviction: only full buckets are ever forgotten.
func TestKeyedEvictionNeverRefundsDrainedKey(t *testing.T) {
	r := Rate{Burst: 10, PerSecond: 1}
	k := NewKeyed(r, 32)
	now := t0
	for {
		if ok, _ := k.Take("victim", now); !ok {
			break
		}
	}
	admitted := 0
	for i := 0; i < 200_000; i++ {
		now = now.Add(10 * time.Microsecond)
		k.Take(fmt.Sprint("fresh-", i), now)
		if i%100 == 0 {
			if ok, _ := k.Take("victim", now); ok {
				admitted++
			}
		}
	}
	elapsed := now.Sub(t0).Seconds()
	if max := int(elapsed*r.PerSecond) + 1; admitted > max {
		t.Fatalf("victim admitted %d in %.1fs, refill allows %d", admitted, elapsed, max)
	}
}

// Randomized equivalence: every decision on a key's own bucket equals the
// decision an unbounded reference set would make, and overflow admissions
// never exceed one bucket's budget.
func TestKeyedOwnBucketsMatchUnboundedReference(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	r := Rate{Burst: 4, PerSecond: 3}
	k := NewKeyed(r, 16)
	ref := map[string]*Bucket{}
	overflowAdmitted := 0
	now := t0
	for i := 0; i < 300_000; i++ {
		now = now.Add(time.Duration(rng.Intn(3000)) * time.Microsecond)
		key := fmt.Sprint("k", rng.Intn(64))
		before := k.Overflowed
		ok, _ := k.Take(key, now)
		if k.Overflowed != before {
			if ok {
				overflowAdmitted++
			}
			continue
		}
		b := ref[key]
		if b == nil {
			nb := NewBucket(r, now)
			b = &nb
			ref[key] = b
		}
		if want, _ := b.Take(r, now); want != ok {
			t.Fatalf("step %d key %s: bounded %v, reference %v", i, key, ok, want)
		}
	}
	if max := int(r.Burst + now.Sub(t0).Seconds()*r.PerSecond); overflowAdmitted > max {
		t.Fatal("overflow bucket exceeded its budget", overflowAdmitted, max)
	}
}
