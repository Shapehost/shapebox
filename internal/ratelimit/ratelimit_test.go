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

// Regression for the PR #388 review: a client charged to the overflow bucket
// while the set is full must not receive a fresh full bucket when the next
// sweep frees space. With Burst 60 and 20/s, the client may be admitted at
// most 60 + 0.25*20 = 65 times in 250 ms; before the fix it got 120.
func TestKeyedOverflowDebtSurvivesOwnBucket(t *testing.T) {
	r := Rate{Burst: 60, PerSecond: 20}
	k := NewKeyed(r, 4)
	for i := 0; i < 4; i++ {
		if ok, _ := k.Take(fmt.Sprint("filler-", i), t0); !ok {
			t.Fatal("filler refused")
		}
	}
	drain := func(now time.Time) (admitted int) {
		for {
			ok, _ := k.Take("client", now)
			if !ok {
				return admitted
			}
			admitted++
		}
	}
	before := k.Overflowed
	if got := drain(t0); got != 60 || k.Overflowed == before || k.Len() != 4 {
		t.Fatalf("overflow phase: admitted %d, overflowed %d, len %d", got, k.Overflowed-before, k.Len())
	}
	later := t0.Add(SweepInterval) // fillers are full again and get swept
	before = k.Overflowed
	got := drain(later)
	if k.Overflowed != before || k.Len() != 1 {
		t.Fatalf("client did not move to its own bucket: overflowed %d, len %d", k.Overflowed-before, k.Len())
	}
	if want := int(SweepInterval.Seconds() * r.PerSecond); got != want {
		t.Fatalf("own bucket admitted %d after draining the overflow bucket, want %d (refill only)", got, want)
	}
	if tokens := k.Tokens("client", later); tokens >= 1 {
		t.Fatal("client bucket not drained", tokens)
	}
}

// A clock that steps backwards never refunds a drained key, whether it holds
// its own bucket or is charged to the overflow bucket.
func TestKeyedBackwardsClockNeverRefunds(t *testing.T) {
	r := Rate{Burst: 3, PerSecond: 1}
	k := NewKeyed(r, 1)
	for k.Tokens("own", t0) >= 1 {
		k.Take("own", t0)
	}
	for i := 0; i < 3; i++ {
		k.Take("other", t0) // overflow: "own" is not full, so it is kept
	}
	for _, step := range []time.Duration{-time.Hour, -time.Second, 0} {
		now := t0.Add(step)
		if ok, _ := k.Take("own", now); ok {
			t.Fatal("own bucket refunded at", step)
		}
		if ok, _ := k.Take("other", now); ok {
			t.Fatal("overflow bucket refunded at", step)
		}
	}
}

// Randomized budget check: every admission of a key, whether charged to its
// own bucket or to the overflow bucket, is affordable from an unbounded
// reference bucket charged only by that key's admissions, and overflow
// admissions never exceed one bucket's budget. Decisions may only be stricter
// than the reference (a key that inherited overflow debt, or one refused by a
// shared overflow bucket).
//
// Uniform traffic alone rarely lets one untracked key drain the overflow
// bucket, so the bursty mode sends half the requests to a hot key that moves
// to a fresh key every 200 steps: the hot key arrives while the set is full,
// drains the overflow bucket and gets its own bucket at a later sweep, which
// is exactly the overflow-debt refund (PR #388 review) this test must catch.
func TestKeyedNeverExceedsUnboundedReference(t *testing.T) {
	for _, mode := range []string{"uniform", "bursty"} {
		for _, seed := range []int64{7, 11, 23} {
			rng := rand.New(rand.NewSource(seed))
			r := Rate{Burst: 4, PerSecond: 3}
			k := NewKeyed(r, 16)
			ref := map[string]*Bucket{}
			overflowAdmitted, exact, stricter := 0, 0, 0
			now := t0
			for i := 0; i < 300_000; i++ {
				now = now.Add(time.Duration(rng.Intn(3000)) * time.Microsecond)
				key := fmt.Sprint("k", rng.Intn(64))
				if mode == "bursty" && rng.Intn(2) == 0 {
					key = fmt.Sprint("hot", i/200)
				}
				b := ref[key]
				if b == nil {
					nb := NewBucket(r, now)
					b = &nb
					ref[key] = b
				}
				refTokens := b.Tokens(r, now)
				before := k.Overflowed
				ok, _ := k.Take(key, now)
				if k.Overflowed != before && ok {
					overflowAdmitted++
				}
				if ok {
					if took, _ := b.Take(r, now); !took {
						t.Fatalf("%s seed %d step %d key %s: admitted beyond its own budget (%.3f tokens)", mode, seed, i, key, refTokens)
					}
				}
				if ok == (refTokens >= 1) {
					exact++
				} else {
					stricter++
				}
			}
			if max := int(r.Burst + now.Sub(t0).Seconds()*r.PerSecond); overflowAdmitted > max {
				t.Fatal("overflow bucket exceeded its budget", overflowAdmitted, max)
			}
			if exact == 0 || stricter == 0 {
				t.Fatalf("%s seed %d: degenerate run (exact %d, stricter %d)", mode, seed, exact, stricter)
			}
		}
	}
}
